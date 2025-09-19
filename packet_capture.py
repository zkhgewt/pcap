"""
抓包引擎模块
负责对选中进程进行数据包捕获
"""

import threading
import time
import os
import socket
from datetime import datetime
from typing import List, Dict, Set, Optional, Callable
from collections import defaultdict

try:
    from scapy.all import sniff, wrpcap, Ether, IP, TCP, UDP, Raw
    from scapy.interfaces import get_if_list
    SCAPY_AVAILABLE = True
except ImportError:
    print("警告: scapy 未安装，抓包功能将不可用")
    SCAPY_AVAILABLE = False

try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:
    print("警告: psutil 未安装，进程关联功能将不可用")
    PSUTIL_AVAILABLE = False


class PacketInfo:
    """数据包信息类"""
    
    def __init__(self, packet, timestamp: float, process_id: int = None):
        self.packet = packet
        self.timestamp = timestamp
        self.process_id = process_id
        self.size = len(packet)
        self.five_tuple = self._extract_five_tuple()
        self.protocol = self._get_protocol()
    
    def _extract_five_tuple(self) -> Dict:
        """提取五元组信息"""
        try:
            if not self.packet.haslayer(IP):
                return {}
            
            ip_layer = self.packet[IP]
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            protocol = "OTHER"
            src_port = dst_port = 0
            
            if self.packet.haslayer(TCP):
                tcp_layer = self.packet[TCP]
                src_port = tcp_layer.sport
                dst_port = tcp_layer.dport
                protocol = "TCP"
            elif self.packet.haslayer(UDP):
                udp_layer = self.packet[UDP]
                src_port = udp_layer.sport
                dst_port = udp_layer.dport
                protocol = "UDP"
            
            return {
                'src_ip': src_ip,
                'src_port': src_port,
                'dst_ip': dst_ip,
                'dst_port': dst_port,
                'protocol': protocol,
                'key': f"{src_ip}:{src_port}-{dst_ip}:{dst_port}-{protocol}"
            }
        except Exception as e:
            print(f"提取五元组失败: {e}")
            return {}
    
    def _get_protocol(self) -> str:
        """获取协议类型"""
        five_tuple = self.five_tuple
        return five_tuple.get('protocol', 'OTHER') if five_tuple else 'OTHER'


class ProcessPacketCapture:
    """单个进程的抓包器"""
    
    def __init__(self, process_id: int, process_name: str, output_dir: str = "captures"):
        self.process_id = process_id
        self.process_name = process_name
        self.output_dir = output_dir
        self.is_capturing = False
        self.is_stopped = False  # 新增：标记抓包是否已停止
        self.capture_thread = None
        self.packets = []
        self.packet_count = 0
        self.total_bytes = 0
        self.start_time = None
        self.pcap_filename = None
        
        # 创建输出目录
        os.makedirs(output_dir, exist_ok=True)
        
        # 回调函数
        self.packet_callback = None
        self.stats_callback = None
        
        # 获取进程相关的端口和连接
        self.process_ports = self._get_process_ports()
        self.process_connections = self._get_process_connections()
        
        # 缓存刷新间隔（秒）
        self.last_connection_update = 0
        self.connection_cache_interval = 10  # 每10秒更新一次连接缓存
        
        # 包过滤配置
        self.min_packet_length = 300  # 最小包长度（字节）
        self.max_packets_per_connection = 15  # 每个连接最大包数
        
        # 连接跟踪字典：{connection_key: packet_count}
        self.connection_packet_counts = defaultdict(int)
        
        # 调试统计
        self.debug_stats = {
            'total_captured': 0,      # 总捕获包数
            'passed_target_check': 0, # 通过目标验证的包数
            'passed_length_check': 0, # 通过长度验证的包数
            'written_to_pcap': 0,     # 写入PCAP的包数
            'exact_matches': 0,       # 精确匹配的包数
            'port_matches': 0,        # 端口匹配的包数
            'rejected_packets': 0     # 被拒绝的包数
        }
        
    def set_packet_callback(self, callback: Callable):
        """设置数据包回调函数"""
        self.packet_callback = callback
    
    def set_stats_callback(self, callback: Callable):
        """设置统计回调函数"""
        self.stats_callback = callback
    
    def enable_debug_mode(self):
        """启用调试模式"""
        self._debug_mode = True
        print(f"进程 {self.process_id} 调试模式已启用")
    
    def disable_debug_mode(self):
        """禁用调试模式"""
        self._debug_mode = False
        print(f"进程 {self.process_id} 调试模式已禁用")
    
    def get_process_info_summary(self) -> Dict:
        """获取进程信息摘要（用于调试）"""
        return {
            'process_id': self.process_id,
            'process_name': self.process_name,
            'process_ports': list(self.process_ports),
            'process_connections': list(self.process_connections.keys()),
            'connection_count': len(self.process_connections),
            'port_count': len(self.process_ports),
            'is_capturing': self.is_capturing,
            'debug_stats': self.debug_stats.copy(),
            'pcap_filename': self.get_pcap_filename(),
            'packet_count': self.packet_count,
            'total_bytes': self.total_bytes
        }
    
    def set_packet_filter_config(self, min_length: int = 300, max_packets_per_connection: int = 15):
        """设置包过滤配置"""
        self.min_packet_length = min_length
        self.max_packets_per_connection = max_packets_per_connection
        print(f"包过滤配置已更新: 最小长度={min_length}字节, 每连接最大包数={max_packets_per_connection}")
    
    def reset_connection_counts(self):
        """重置连接计数器"""
        self.connection_packet_counts.clear()
        print("连接计数器已重置")
    
    def _get_connection_key(self, packet_info: PacketInfo) -> str:
        """生成连接的唯一标识符"""
        five_tuple = packet_info.five_tuple
        if not five_tuple:
            return ""
        
        # 使用五元组生成连接键，确保双向连接使用同一个键
        src_ip = five_tuple.get('src_ip', '')
        dst_ip = five_tuple.get('dst_ip', '')
        src_port = five_tuple.get('src_port', 0)
        dst_port = five_tuple.get('dst_port', 0)
        protocol = five_tuple.get('protocol', '')
        
        # 创建标准化的连接键（较小的IP:端口在前）
        if (src_ip, src_port) <= (dst_ip, dst_port):
            return f"{src_ip}:{src_port}-{dst_ip}:{dst_port}-{protocol}"
        else:
            return f"{dst_ip}:{dst_port}-{src_ip}:{src_port}-{protocol}"
    
    def _get_process_ports(self) -> Set[int]:
        """获取进程使用的端口"""
        ports = set()
        if not PSUTIL_AVAILABLE:
            return ports
        
        try:
            proc = psutil.Process(self.process_id)
            connections = proc.connections(kind='inet')
            
            for conn in connections:
                if conn.laddr:
                    ports.add(conn.laddr.port)
                if conn.raddr:
                    ports.add(conn.raddr.port)
                    
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            print(f"无法获取进程 {self.process_id} 的端口信息")
        except Exception as e:
            print(f"获取进程端口失败: {e}")
        
        return ports
    
    def _get_process_connections(self) -> Dict[str, Dict]:
        """获取进程的网络连接详细信息"""
        connections = {}
        if not PSUTIL_AVAILABLE:
            return connections
        
        try:
            proc = psutil.Process(self.process_id)
            conn_list = proc.connections(kind='inet')
            
            for conn in conn_list:
                if conn.laddr and conn.raddr:
                    # 创建连接键（双向）
                    local_addr = f"{conn.laddr.ip}:{conn.laddr.port}"
                    remote_addr = f"{conn.raddr.ip}:{conn.raddr.port}"
                    
                    # 标准化连接键
                    if (conn.laddr.ip, conn.laddr.port) <= (conn.raddr.ip, conn.raddr.port):
                        key = f"{local_addr}-{remote_addr}-{conn.type.name}"
                    else:
                        key = f"{remote_addr}-{local_addr}-{conn.type.name}"
                    
                    connections[key] = {
                        'local_addr': conn.laddr,
                        'remote_addr': conn.raddr,
                        'status': conn.status,
                        'type': conn.type.name,
                        'family': conn.family.name
                    }
                    
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            print(f"无法获取进程 {self.process_id} 的连接信息")
        except Exception as e:
            print(f"获取进程连接失败: {e}")
        
        return connections
    
    def _update_process_info(self):
        """更新进程信息（端口和连接）"""
        current_time = time.time()
        if current_time - self.last_connection_update > self.connection_cache_interval:
            self.process_ports = self._get_process_ports()
            self.process_connections = self._get_process_connections()
            self.last_connection_update = current_time
            print(f"进程 {self.process_id} 信息已更新: {len(self.process_ports)} 个端口, {len(self.process_connections)} 个连接")
    
    def start_capture(self, interface: str = None, filter_expr: str = "") -> bool:
        """开始抓包"""
        if not SCAPY_AVAILABLE:
            print("Scapy 不可用，无法开始抓包")
            return False
        
        if self.is_capturing:
            print(f"进程 {self.process_id} 已在抓包中")
            return False
        
        # 生成PCAP文件名
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.pcap_filename = os.path.join(
            self.output_dir, 
            f"{self.process_name}_{self.process_id}_{timestamp}.pcap"
        )
        
        # 清空之前的数据
        self.packets.clear()
        self.packet_count = 0
        self.total_bytes = 0
        self.start_time = time.time()
        
        # 构建过滤表达式
        capture_filter = self._build_filter(filter_expr)
        
        # 启动抓包线程
        self.is_capturing = True
        self.capture_thread = threading.Thread(
            target=self._capture_loop,
            args=(interface, capture_filter),
            daemon=True
        )
        self.capture_thread.start()
        
        print(f"开始抓包进程 {self.process_id} ({self.process_name})")
        print(f"PCAP文件: {self.pcap_filename}")
        print(f"过滤条件: {capture_filter}")
        
        return True
    
    def _build_filter(self, additional_filter: str = "") -> str:
        """构建抓包过滤条件"""
        port_filters = []
        
        # 基于进程端口构建过滤条件
        if self.process_ports:
            for port in self.process_ports:
                port_filters.append(f"port {port}")
        
        # 如果没有进程端口，使用通用过滤器捕获TCP/UDP流量
        if not port_filters:
            print(f"进程 {self.process_id} 没有检测到端口，使用通用过滤器")
            # 只捕获TCP和UDP包，排除广播等噪音
            filter_expr = "tcp or udp"
        else:
            filter_expr = " or ".join(port_filters)
        
        # 添加额外的过滤条件
        if additional_filter:
            filter_expr = f"({filter_expr}) and ({additional_filter})"
        
        return filter_expr
    
    def _capture_loop(self, interface: str, filter_expr: str):
        """抓包循环"""
        try:
            print(f"开始在接口 {interface or '默认'} 上抓包")
            sniff(
                iface=interface,
                prn=self._packet_handler,
                filter=filter_expr,
                stop_filter=lambda x: not self.is_capturing,
                store=False
            )
        except PermissionError as e:
            print(f"权限不足，无法进行抓包: {e}")
            print("请以管理员权限运行程序")
            self.is_capturing = False
        except Exception as e:
            print(f"抓包过程中发生错误: {e}")
            # 检查是否是权限相关的错误
            if "permission" in str(e).lower() or "access" in str(e).lower():
                print("可能的权限问题，请以管理员权限运行程序")
            self.is_capturing = False
        finally:
            if self.is_capturing:
                self.is_capturing = False
            print(f"进程 {self.process_id} 抓包已停止")
    
    def _packet_handler(self, packet):
        """数据包处理器"""
        if not self.is_capturing:
            return
        
        try:
            # 调试统计：总捕获包数
            self.debug_stats['total_captured'] += 1
            
            # 创建数据包信息
            packet_info = PacketInfo(packet, time.time(), self.process_id)
            
            # 验证数据包是否与目标进程相关
            if not self._is_target_packet(packet_info):
                self.debug_stats['rejected_packets'] += 1
                return
            
            self.debug_stats['passed_target_check'] += 1
            
            # 应用包长度过滤
            if not self._check_packet_length(packet_info):
                self.debug_stats['rejected_packets'] += 1
                return
            
            self.debug_stats['passed_length_check'] += 1
            
            # 应用连接包数量限制
            if not self._check_connection_limit(packet_info):
                self.debug_stats['rejected_packets'] += 1
                return
            
            # 存储数据包
            self.packets.append(packet_info)
            self.packet_count += 1
            self.total_bytes += packet_info.size
            
            # 实时写入PCAP文件
            self._write_packet_to_file(packet)
            self.debug_stats['written_to_pcap'] += 1
            
            # 调用回调函数
            if self.packet_callback:
                self.packet_callback(packet_info)
            
            if self.stats_callback:
                self.stats_callback(self.get_statistics())
                
        except Exception as e:
            print(f"处理数据包时发生错误: {e}")
    
    def _check_packet_length(self, packet_info: PacketInfo) -> bool:
        """检查数据包长度是否符合要求"""
        return packet_info.size >= self.min_packet_length
    
    def _check_connection_limit(self, packet_info: PacketInfo) -> bool:
        """检查连接的包数量是否超过限制"""
        connection_key = self._get_connection_key(packet_info)
        if not connection_key:
            return True  # 如果无法生成连接键，默认允许
        
        # 检查当前连接的包计数
        current_count = self.connection_packet_counts[connection_key]
        if current_count >= self.max_packets_per_connection:
            return False  # 超过限制，拒绝该包
        
        # 增加计数
        self.connection_packet_counts[connection_key] += 1
        return True
    
    def _is_target_packet(self, packet_info: PacketInfo) -> bool:
        """判断数据包是否属于目标进程"""
        five_tuple = packet_info.five_tuple
        if not five_tuple:
            return False
        
        # 定期更新进程信息
        self._update_process_info()
        
        # 方法1: 精确连接匹配（最准确）
        exact_match = self._match_exact_connection(five_tuple)
        if exact_match:
            self.debug_stats['exact_matches'] += 1
            if hasattr(self, '_debug_mode') and self._debug_mode:
                print(f"进程 {self.process_id} 精确匹配: {five_tuple.get('key', '')}")
            return True
        
        # 方法2: 端口匹配（备用方法）
        port_match = self._match_by_ports(five_tuple)
        if port_match:
            self.debug_stats['port_matches'] += 1
            if hasattr(self, '_debug_mode') and self._debug_mode:
                print(f"进程 {self.process_id} 端口匹配: {five_tuple.get('key', '')}")
            return True
        
        # 调试信息：记录不匹配的数据包
        if hasattr(self, '_debug_mode') and self._debug_mode:
            print(f"进程 {self.process_id} 不匹配: {five_tuple.get('key', '')}")
        
        return False
    
    def _match_exact_connection(self, five_tuple: Dict) -> bool:
        """通过精确连接匹配"""
        if not five_tuple:
            return False
        
        src_ip = five_tuple.get('src_ip', '')
        dst_ip = five_tuple.get('dst_ip', '')
        src_port = five_tuple.get('src_port', 0)
        dst_port = five_tuple.get('dst_port', 0)
        protocol = five_tuple.get('protocol', '').upper()
        
        # 创建标准化连接键
        if (src_ip, src_port) <= (dst_ip, dst_port):
            key = f"{src_ip}:{src_port}-{dst_ip}:{dst_port}-{protocol}"
        else:
            key = f"{dst_ip}:{dst_port}-{src_ip}:{src_port}-{protocol}"
        
        return key in self.process_connections
    
    def _match_by_ports(self, five_tuple: Dict) -> bool:
        """通过端口匹配（备用方法）"""
        if not five_tuple:
            return False
        
        src_port = five_tuple.get('src_port', 0)
        dst_port = five_tuple.get('dst_port', 0)
        
        # 检查源端口或目标端口是否在进程端口列表中
        return (src_port in self.process_ports or dst_port in self.process_ports)
    
    def _write_packet_to_file(self, packet):
        """将数据包写入PCAP文件"""
        try:
            # 使用追加模式写入
            wrpcap(self.pcap_filename, [packet], append=True)
        except Exception as e:
            print(f"写入PCAP文件失败: {e}")
    
    def stop_capture(self):
        """停止抓包"""
        self.is_capturing = False
        if self.capture_thread and self.capture_thread.is_alive():
            self.capture_thread.join(timeout=3)
        
        print(f"进程 {self.process_id} 抓包已停止，共捕获 {self.packet_count} 个数据包")
    
    def get_statistics(self) -> Dict:
        """获取抓包统计信息"""
        duration = time.time() - self.start_time if self.start_time else 0
        return {
            'process_id': self.process_id,
            'process_name': self.process_name,
            'packet_count': self.packet_count,
            'total_bytes': self.total_bytes,
            'duration': duration,
            'pcap_file': self.pcap_filename,
            'is_capturing': self.is_capturing,
            'filter_config': {
                'min_packet_length': self.min_packet_length,
                'max_packets_per_connection': self.max_packets_per_connection
            },
            'connection_counts': dict(self.connection_packet_counts),
            'active_connections': len(self.connection_packet_counts)
        }
    
    def get_pcap_filename(self) -> str:
        """获取PCAP文件名"""
        return self.pcap_filename or ""


class PacketCaptureEngine:
    """多进程抓包引擎"""
    
    def __init__(self, output_dir: str = "captures"):
        self.output_dir = output_dir
        self.process_captures = {}  # {pid: ProcessPacketCapture}
        self.is_running = False
        
        # 创建输出目录
        os.makedirs(output_dir, exist_ok=True)
        
        # 全局回调函数
        self.global_packet_callback = None
        self.global_stats_callback = None
    
    def set_global_callbacks(self, packet_callback: Callable = None, 
                           stats_callback: Callable = None):
        """设置全局回调函数"""
        self.global_packet_callback = packet_callback
        self.global_stats_callback = stats_callback
    
    def set_filter_config_for_all(self, min_length: int = 300, max_packets_per_connection: int = 15):
        """为所有进程设置包过滤配置"""
        for capture in self.process_captures.values():
            capture.set_packet_filter_config(min_length, max_packets_per_connection)
        print(f"已为 {len(self.process_captures)} 个进程设置过滤配置")
    
    def set_filter_config_for_process(self, process_id: int, min_length: int = 300, 
                                    max_packets_per_connection: int = 15):
        """为特定进程设置包过滤配置"""
        if process_id in self.process_captures:
            self.process_captures[process_id].set_packet_filter_config(min_length, max_packets_per_connection)
            print(f"已为进程 {process_id} 设置过滤配置")
        else:
            print(f"进程 {process_id} 不在抓包列表中")
    
    def reset_all_connection_counts(self):
        """重置所有进程的连接计数器"""
        for capture in self.process_captures.values():
            capture.reset_connection_counts()
        print(f"已重置 {len(self.process_captures)} 个进程的连接计数器")
    
    def get_available_interfaces(self) -> List[str]:
        """获取可用的网络接口"""
        if not SCAPY_AVAILABLE:
            return []
        
        try:
            return get_if_list()
        except Exception as e:
            print(f"获取网络接口失败: {e}")
            return []
    
    def start_capture_for_processes(self, process_ids: List[int], 
                                  process_names: Dict[int, str] = None,
                                  interface: str = None, 
                                  filter_expr: str = "") -> bool:
        """为多个进程启动抓包"""
        if not process_ids:
            print("没有指定要抓包的进程")
            return False
        
        success_count = 0
        
        for pid in process_ids:
            process_name = process_names.get(pid, f"Process_{pid}") if process_names else f"Process_{pid}"
            
            # 创建进程抓包器
            capture = ProcessPacketCapture(pid, process_name, self.output_dir)
            
            # 设置回调函数
            if self.global_packet_callback:
                capture.set_packet_callback(self.global_packet_callback)
            if self.global_stats_callback:
                capture.set_stats_callback(self.global_stats_callback)
            
            # 启动抓包
            if capture.start_capture(interface, filter_expr):
                self.process_captures[pid] = capture
                success_count += 1
            else:
                print(f"启动进程 {pid} 抓包失败")
        
        self.is_running = success_count > 0
        print(f"成功启动 {success_count}/{len(process_ids)} 个进程的抓包")
        
        return success_count > 0
    
    def stop_capture_for_process(self, process_id: int):
        """停止指定进程的抓包"""
        if process_id in self.process_captures:
            self.process_captures[process_id].stop_capture()
            del self.process_captures[process_id]
            print(f"已停止进程 {process_id} 的抓包")
        
        # 检查是否还有其他进程在抓包
        self.is_running = len(self.process_captures) > 0
    
    def stop_all_captures(self):
        """停止所有抓包"""
        for pid, capture in self.process_captures.items():
            capture.stop_capture()
            # 标记为已停止，但保留数据供查看
            capture.is_stopped = True
        
        # 不清空process_captures，保留数据供查看
        # self.process_captures.clear()  # 注释掉，保留抓包数据
        self.is_running = False
        print("已停止所有抓包，数据保留供查看")
    
    def get_capture_statistics(self) -> Dict:
        """获取所有抓包的统计信息"""
        total_packets = 0
        total_bytes = 0
        active_captures = 0
        
        for capture in self.process_captures.values():
            stats = capture.get_statistics()
            total_packets += stats['packet_count']
            total_bytes += stats['total_bytes']
            if stats['is_capturing']:
                active_captures += 1
        
        return {
            'total_processes': len(self.process_captures),
            'active_captures': active_captures,
            'total_packets': total_packets,
            'total_bytes': total_bytes,
            'is_running': self.is_running
        }
    
    def get_process_statistics(self, process_id: int) -> Dict:
        """获取指定进程的统计信息"""
        if process_id in self.process_captures:
            return self.process_captures[process_id].get_statistics()
        return {}
    
    def get_pcap_files(self) -> Dict[int, str]:
        """获取所有PCAP文件路径"""
        files = {}
        for pid, capture in self.process_captures.items():
            files[pid] = capture.get_pcap_filename()
        return files
    
    def is_capturing(self) -> bool:
        """检查是否正在抓包"""
        return self.is_running
    
    def enable_debug_for_process(self, process_id: int):
        """为特定进程启用调试模式"""
        if process_id in self.process_captures:
            self.process_captures[process_id].enable_debug_mode()
        else:
            print(f"进程 {process_id} 不在抓包列表中")
    
    def disable_debug_for_process(self, process_id: int):
        """为特定进程禁用调试模式"""
        if process_id in self.process_captures:
            self.process_captures[process_id].disable_debug_mode()
        else:
            print(f"进程 {process_id} 不在抓包列表中")
    
    def get_process_debug_info(self, process_id: int) -> Dict:
        """获取进程调试信息"""
        if process_id in self.process_captures:
            return self.process_captures[process_id].get_process_info_summary()
        return {}


# 测试代码
if __name__ == "__main__":
    import time
    
    def on_packet(packet_info):
        print(f"捕获数据包: {packet_info.five_tuple.get('key', 'Unknown')} "
              f"大小: {packet_info.size} 字节")
    
    def on_stats(stats):
        print(f"统计: 进程 {stats['process_id']} - "
              f"数据包: {stats['packet_count']}, "
              f"字节: {stats['total_bytes']}")
    
    # 创建抓包引擎
    engine = PacketCaptureEngine()
    engine.set_global_callbacks(on_packet, on_stats)
    
    # 获取当前进程ID进行测试
    import os
    test_pid = os.getpid()
    
    print(f"开始测试抓包，目标进程: {test_pid}")
    
    # 启动抓包
    if engine.start_capture_for_processes([test_pid], {test_pid: "TestProcess"}):
        try:
            time.sleep(10)  # 运行10秒
        except KeyboardInterrupt:
            pass
        finally:
            engine.stop_all_captures()
    
    print("测试完成")

