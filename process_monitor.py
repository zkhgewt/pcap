"""
进程信息获取模块
负责收集系统中所有进程及其网络连接信息
"""

import psutil
import time
from datetime import datetime
from typing import List, Dict, Tuple, Optional
import threading


class ProcessInfo:
    """进程信息类"""
    
    def __init__(self, pid: int, name: str, exe_path: str = "", 
                 connections: List = None, create_time: float = 0):
        self.pid = pid
        self.name = name
        self.exe_path = exe_path
        self.connections = connections or []
        self.create_time = create_time
        self.last_activity = time.time()
        self.connection_count = len(self.connections)
        
        # 添加网络IO统计信息
        self.network_io_stats = {
            'bytes_sent': 0,
            'bytes_recv': 0,
            'packets_sent': 0,
            'packets_recv': 0,
            'last_update': time.time()
        }
        self._last_io_counters = None
    
    def update_connections(self, connections: List):
        """更新网络连接信息"""
        self.connections = connections
        self.connection_count = len(connections)
        self.last_activity = time.time()
    
    def update_network_io_stats(self):
        """更新网络IO统计信息"""
        try:
            import psutil
            proc = psutil.Process(self.pid)
            io_counters = proc.io_counters()
            
            current_time = time.time()
            
            if self._last_io_counters is not None:
                # 计算增量
                bytes_sent_delta = io_counters.write_bytes - self._last_io_counters.write_bytes
                bytes_recv_delta = io_counters.read_bytes - self._last_io_counters.read_bytes
                
                # 更新累计统计
                self.network_io_stats['bytes_sent'] += max(0, bytes_sent_delta)
                self.network_io_stats['bytes_recv'] += max(0, bytes_recv_delta)
                
            self._last_io_counters = io_counters
            self.network_io_stats['last_update'] = current_time
            
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            # 进程可能已经退出或无权限访问
            pass
        except AttributeError:
            # 某些系统可能不支持io_counters
            pass
        except Exception as e:
            # 其他错误，静默处理
            pass
    
    def get_network_traffic_info(self) -> Dict[str, int]:
        """获取网络流量信息"""
        return {
            'bytes_sent': self.network_io_stats['bytes_sent'],
            'bytes_recv': self.network_io_stats['bytes_recv'],
            'total_bytes': self.network_io_stats['bytes_sent'] + self.network_io_stats['bytes_recv'],
            'last_update': self.network_io_stats['last_update']
        }
    
    def get_display_info(self) -> Dict:
        """获取用于界面显示的信息"""
        return {
            'pid': self.pid,
            'name': self.name,
            'exe_path': self.exe_path,
            'connection_count': self.connection_count,
            'last_activity': datetime.fromtimestamp(self.last_activity).strftime('%H:%M:%S'),
            'create_time': datetime.fromtimestamp(self.create_time).strftime('%Y-%m-%d %H:%M:%S') if self.create_time else '',
        }


class NetworkConnection:
    """网络连接信息类"""
    
    def __init__(self, local_addr: Tuple, remote_addr: Tuple, 
                 status: str, family: int, type: int):
        self.local_addr = local_addr  # (ip, port)
        self.remote_addr = remote_addr  # (ip, port)
        self.status = status
        self.family = family  # socket.AF_INET or socket.AF_INET6
        self.type = type  # socket.SOCK_STREAM or socket.SOCK_DGRAM
        self.protocol = self._get_protocol()
        self.five_tuple = self._generate_five_tuple()
    
    def _get_protocol(self) -> str:
        """获取协议类型"""
        import socket
        # 处理psutil返回的socket类型，可能是枚举值或整数
        if hasattr(self.type, 'value'):
            type_value = self.type.value
        else:
            type_value = self.type
            
        if type_value == socket.SOCK_STREAM:  # TCP
            return "TCP"
        elif type_value == socket.SOCK_DGRAM:  # UDP
            return "UDP"
        else:
            return "OTHER"
    
    def _generate_five_tuple(self) -> str:
        """生成五元组标识"""
        local_ip = self.local_addr[0] if self.local_addr else ""
        local_port = self.local_addr[1] if self.local_addr else 0
        
        # 处理监听连接（没有远程地址）
        if self.remote_addr:
            remote_ip = self.remote_addr[0]
            remote_port = self.remote_addr[1]
        else:
            # 对于LISTEN状态的连接，使用特殊标识
            remote_ip = "*"
            remote_port = "*"
        
        return f"{local_ip}:{local_port}-{remote_ip}:{remote_port}-{self.protocol}"
    
    def get_display_info(self) -> Dict:
        """获取用于界面显示的信息"""
        return {
            'local_ip': self.local_addr[0] if self.local_addr else "",
            'local_port': self.local_addr[1] if self.local_addr else 0,
            'remote_ip': self.remote_addr[0] if self.remote_addr else "*",
            'remote_port': self.remote_addr[1] if self.remote_addr else "*",
            'protocol': self.protocol,
            'status': self.status,
            'five_tuple': self.five_tuple,
            'is_listening': self.status == 'LISTEN',
            'connection_type': self._get_connection_type()
        }
    
    def _get_connection_type(self) -> str:
        """获取连接类型描述"""
        if self.status == 'LISTEN':
            return f"监听({self.protocol})"
        elif self.status == 'ESTABLISHED':
            return f"已建立({self.protocol})"
        elif self.remote_addr:
            return f"{self.status}({self.protocol})"
        else:
            return f"本地({self.protocol})"


class ProcessMonitor:
    """进程监控器"""
    
    def __init__(self):
        self.processes = {}  # {pid: ProcessInfo}
        self.network_processes = {}  # 只包含有网络连接的进程
        self.monitoring = False
        self.monitor_thread = None
        self.update_interval = 5  # 秒
        self.last_update = 0
        self._debug_enabled = False  # 调试模式
        
        # 回调函数
        self.process_update_callback = None
    
    def set_process_update_callback(self, callback):
        """设置进程更新回调函数"""
        self.process_update_callback = callback
    
    def enable_debug(self):
        """启用调试模式"""
        self._debug_enabled = True
        print("进程监控器调试模式已启用")
    
    def disable_debug(self):
        """禁用调试模式"""
        self._debug_enabled = False
        print("进程监控器调试模式已禁用")
    
    def start_monitoring(self):
        """开始监控进程"""
        if not self.monitoring:
            self.monitoring = True
            self.monitor_thread = threading.Thread(target=self._monitor_loop, daemon=True)
            self.monitor_thread.start()
            print("进程监控已启动")
    
    def stop_monitoring(self):
        """停止监控进程"""
        self.monitoring = False
        if self.monitor_thread and self.monitor_thread.is_alive():
            self.monitor_thread.join(timeout=2)
        print("进程监控已停止")
    
    def _monitor_loop(self):
        """监控循环"""
        while self.monitoring:
            try:
                self.update_processes()
                time.sleep(self.update_interval)
            except Exception as e:
                print(f"进程监控循环出错: {e}")
                time.sleep(1)
    
    def update_processes(self):
        """更新进程信息"""
        try:
            current_time = time.time()
            new_network_processes = {}
            
            # 获取所有进程
            for proc in psutil.process_iter(['pid', 'name', 'exe', 'create_time']):
                try:
                    pid = proc.info['pid']
                    name = proc.info['name']
                    exe_path = proc.info['exe'] or ""
                    create_time = proc.info['create_time']
                    
                    # 获取进程的网络连接
                    connections = self._get_process_connections(pid)
                    
                    # 只保存有网络连接的进程
                    if connections:
                        if pid in self.network_processes:
                            # 更新现有进程
                            self.network_processes[pid].update_connections(connections)
                            # 更新网络IO统计
                            self.network_processes[pid].update_network_io_stats()
                            new_network_processes[pid] = self.network_processes[pid]
                        else:
                            # 新进程
                            new_process = ProcessInfo(
                                pid, name, exe_path, connections, create_time
                            )
                            # 初始化网络IO统计
                            new_process.update_network_io_stats()
                            new_network_processes[pid] = new_process
                        
                        # 同时更新主进程字典
                        self.processes[pid] = new_network_processes[pid]
                
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    continue
                except Exception as e:
                    print(f"获取进程 {pid} 信息失败: {e}")
                    continue
            
            # 更新网络进程列表
            self.network_processes = new_network_processes
            self.last_update = current_time
            
            # 调用回调函数
            if self.process_update_callback:
                self.process_update_callback(self.network_processes)
                
        except Exception as e:
            print(f"更新进程信息失败: {e}")
    
    def _get_process_connections(self, pid: int) -> List[NetworkConnection]:
        """获取指定进程的网络连接"""
        connections = []
        try:
            proc = psutil.Process(pid)
            # 获取所有类型的网络连接（IPv4和IPv6）
            conns = proc.connections(kind='inet')
            
            # 调试：记录原始连接数
            if conns and hasattr(self, '_debug_enabled') and self._debug_enabled:
                print(f"[DEBUG] 进程 {pid} ({proc.name()}) 原始连接数: {len(conns)}")
            
            for conn in conns:
                try:
                    # 调试：输出连接详情
                    if hasattr(self, '_debug_enabled') and self._debug_enabled:
                        print(f"  [DEBUG] 连接: {conn.laddr} -> {conn.raddr} ({conn.status}) [{conn.family.name}]")
                    
                    # 确保所有连接都被统计，包括：
                    # 1. LISTEN状态的连接（服务器端监听）
                    # 2. ESTABLISHED状态的连接（已建立的连接）
                    # 3. 其他状态的连接（TIME_WAIT, CLOSE_WAIT等）
                    
                    # 对于LISTEN状态的连接，raddr可能为None或空
                    remote_addr = conn.raddr if conn.raddr else None
                    
                    net_conn = NetworkConnection(
                        conn.laddr,
                        remote_addr,
                        conn.status,
                        conn.family,
                        conn.type
                    )
                    connections.append(net_conn)
                    
                except Exception as e:
                    # 打印详细的错误信息以便调试
                    print(f"解析连接信息失败 (PID {pid}): {e}")
                    print(f"  连接详情: laddr={getattr(conn, 'laddr', 'N/A')}, "
                          f"raddr={getattr(conn, 'raddr', 'N/A')}, "
                          f"status={getattr(conn, 'status', 'N/A')}, "
                          f"family={getattr(conn, 'family', 'N/A')}, "
                          f"type={getattr(conn, 'type', 'N/A')}")
                    continue
            
            # 验证连接数匹配
            if len(connections) != len(conns):
                print(f"[WARNING] 进程 {pid} 连接数不匹配: 原始 {len(conns)} vs 解析后 {len(connections)}")
                # 输出未能解析的连接信息
                if hasattr(self, '_debug_enabled') and self._debug_enabled:
                    print(f"  可能存在解析失败的连接，请检查错误日志")
                    
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            # 这些异常是正常的，进程可能已经退出或没有权限
            if hasattr(self, '_debug_enabled') and self._debug_enabled:
                print(f"[DEBUG] 进程 {pid} 无法访问或已退出")
            pass
        except Exception as e:
            print(f"获取进程 {pid} 连接失败: {e}")
        
        # 调试：输出最终连接统计
        if hasattr(self, '_debug_enabled') and self._debug_enabled and connections:
            print(f"[DEBUG] 进程 {pid} 最终连接数: {len(connections)}")
            # 按状态统计连接
            status_counts = {}
            for conn in connections:
                status = conn.status
                status_counts[status] = status_counts.get(status, 0) + 1
            print(f"  连接状态分布: {status_counts}")
        
        return connections
    
    def get_network_processes(self) -> Dict[int, ProcessInfo]:
        """获取所有有网络连接的进程"""
        return self.network_processes.copy()
    
    def get_process_by_pid(self, pid: int) -> Optional[ProcessInfo]:
        """根据PID获取进程信息"""
        return self.network_processes.get(pid)
    
    def get_processes_by_name(self, name: str) -> List[ProcessInfo]:
        """根据进程名获取进程列表"""
        return [proc for proc in self.network_processes.values() 
                if name.lower() in proc.name.lower()]
    
    def get_pids_for_app(self, app_name: str) -> List[int]:
        """获取指定应用的所有进程ID"""
        pids = []
        for proc in self.network_processes.values():
            if app_name.lower() in proc.name.lower():
                pids.append(proc.pid)
        return pids
    
    def force_update(self):
        """强制更新进程信息"""
        self.update_processes()
    
    def get_process_count(self) -> int:
        """获取网络进程数量"""
        return len(self.network_processes)
    
    def get_total_connections(self) -> int:
        """获取总连接数"""
        return sum(proc.connection_count for proc in self.network_processes.values())


# 测试代码
if __name__ == "__main__":
    import time
    
    def on_process_update(processes):
        print(f"更新时间: {datetime.now().strftime('%H:%M:%S')}")
        print(f"网络进程数: {len(processes)}")
        for pid, proc in list(processes.items())[:5]:  # 只显示前5个
            info = proc.get_display_info()
            print(f"  PID: {info['pid']}, 名称: {info['name']}, 连接数: {info['connection_count']}")
        print("-" * 50)
    
    monitor = ProcessMonitor()
    monitor.set_process_update_callback(on_process_update)
    monitor.start_monitoring()
    
    try:
        time.sleep(30)  # 运行30秒
    except KeyboardInterrupt:
        pass
    finally:
        monitor.stop_monitoring()
        print("测试结束")

