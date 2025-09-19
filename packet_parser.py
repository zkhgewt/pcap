"""
数据解析模块
负责解析捕获的数据包，提取五元组等关键信息
"""

import struct
import socket
import time
from typing import Dict, List, Optional, Tuple
from collections import defaultdict
from datetime import datetime

try:
    from scapy.all import Ether, IP, IPv6, TCP, UDP, ICMP, Raw, rdpcap
    SCAPY_AVAILABLE = True
except ImportError:
    print("警告: scapy 未安装，数据包解析功能将受限")
    SCAPY_AVAILABLE = False


class FiveTuple:
    """五元组信息类"""
    
    def __init__(self, src_ip: str, src_port: int, dst_ip: str, dst_port: int, protocol: str):
        self.src_ip = src_ip
        self.src_port = src_port
        self.dst_ip = dst_ip
        self.dst_port = dst_port
        self.protocol = protocol
        self.key = f"{src_ip}:{src_port}-{dst_ip}:{dst_port}-{protocol}"
    
    def reverse(self):
        """返回反向五元组"""
        return FiveTuple(self.dst_ip, self.dst_port, self.src_ip, self.src_port, self.protocol)
    
    def __str__(self):
        return self.key
    
    def __eq__(self, other):
        return isinstance(other, FiveTuple) and self.key == other.key
    
    def __hash__(self):
        return hash(self.key)


class ConnectionInfo:
    """连接信息类"""
    
    def __init__(self, five_tuple: FiveTuple):
        self.five_tuple = five_tuple
        self.start_time = time.time()
        self.last_activity = time.time()
        self.packet_count = 0
        self.bytes_sent = 0
        self.bytes_received = 0
        self.total_bytes = 0
        self.status = "UNKNOWN"
        self.packets = []  # 存储数据包信息
        
        # TCP 特有信息
        self.tcp_flags = set()
        self.seq_numbers = []
        self.ack_numbers = []
        
        # 统计信息
        self.avg_packet_size = 0
        self.max_packet_size = 0
        self.min_packet_size = float('inf')
    
    def add_packet(self, packet_data: Dict):
        """添加数据包信息"""
        self.packet_count += 1
        self.last_activity = time.time()
        
        packet_size = packet_data.get('size', 0)
        self.total_bytes += packet_size
        
        # 更新统计信息
        if packet_size > self.max_packet_size:
            self.max_packet_size = packet_size
        if packet_size < self.min_packet_size:
            self.min_packet_size = packet_size
        
        self.avg_packet_size = self.total_bytes / self.packet_count
        
        # 根据方向统计字节数
        direction = packet_data.get('direction', 'unknown')
        if direction == 'outbound':
            self.bytes_sent += packet_size
        elif direction == 'inbound':
            self.bytes_received += packet_size
        
        # TCP 特有信息
        if packet_data.get('protocol') == 'TCP':
            flags = packet_data.get('tcp_flags', [])
            self.tcp_flags.update(flags)
            
            seq = packet_data.get('seq_number')
            ack = packet_data.get('ack_number')
            if seq is not None:
                self.seq_numbers.append(seq)
            if ack is not None:
                self.ack_numbers.append(ack)
            
            # 更新连接状态
            self._update_tcp_status(flags)
        
        # 存储数据包信息（限制数量）
        if len(self.packets) < 1000:  # 最多存储1000个数据包信息
            self.packets.append(packet_data)
    
    def _update_tcp_status(self, flags: List[str]):
        """根据TCP标志更新连接状态"""
        if 'SYN' in flags and 'ACK' not in flags:
            self.status = "SYN_SENT"
        elif 'SYN' in flags and 'ACK' in flags:
            self.status = "SYN_RECEIVED"
        elif 'FIN' in flags:
            self.status = "FIN_WAIT"
        elif 'RST' in flags:
            self.status = "RESET"
        elif 'ACK' in flags:
            self.status = "ESTABLISHED"
    
    def get_duration(self) -> float:
        """获取连接持续时间"""
        return self.last_activity - self.start_time
    
    def get_display_info(self) -> Dict:
        """获取用于界面显示的信息"""
        return {
            'src_ip': self.five_tuple.src_ip,
            'src_port': self.five_tuple.src_port,
            'dst_ip': self.five_tuple.dst_ip,
            'dst_port': self.five_tuple.dst_port,
            'protocol': self.five_tuple.protocol,
            'status': self.status,
            'packet_count': self.packet_count,
            'total_bytes': self.total_bytes,
            'bytes_sent': self.bytes_sent,
            'bytes_received': self.bytes_received,
            'duration': self.get_duration(),
            'start_time': datetime.fromtimestamp(self.start_time).strftime('%H:%M:%S'),
            'last_activity': datetime.fromtimestamp(self.last_activity).strftime('%H:%M:%S'),
            'avg_packet_size': self.avg_packet_size,
            'max_packet_size': self.max_packet_size,
            'five_tuple_key': self.five_tuple.key
        }


class PacketParser:
    """数据包解析器"""
    
    def __init__(self, process_id: int = None, process_monitor = None):
        self.connections = {}  # {five_tuple_key: ConnectionInfo}
        self.total_packets = 0
        self.total_bytes = 0
        self.protocol_stats = defaultdict(int)
        self.process_id = process_id  # 如果指定，只处理此进程的连接
        self.process_monitor = process_monitor  # 用于获取进程连接信息
        self.process_connections = set()  # 缓存进程的连接信息
        self._update_process_connections()
        
    def enable_debug_mode(self):
        """启用调试模式"""
        self._debug_mode = True
        
    def disable_debug_mode(self):
        """禁用调试模式"""
        self._debug_mode = False
    
    def _update_process_connections(self):
        """更新进程连接信息"""
        if not self.process_id or not self.process_monitor:
            return
        
        try:
            # 获取指定进程的网络连接
            process_info = self.process_monitor.get_process_by_pid(self.process_id)
            if process_info and process_info.connections:
                self.process_connections.clear()
                for conn in process_info.connections:
                    # 创建连接的五元组标识
                    if conn.local_addr and conn.remote_addr:
                        # 双向连接：local->remote 和 remote->local
                        key1 = f"{conn.local_addr[0]}:{conn.local_addr[1]}-{conn.remote_addr[0]}:{conn.remote_addr[1]}-{conn.protocol}"
                        key2 = f"{conn.remote_addr[0]}:{conn.remote_addr[1]}-{conn.local_addr[0]}:{conn.local_addr[1]}-{conn.protocol}"
                        self.process_connections.add(key1)
                        self.process_connections.add(key2)
        except Exception as e:
            print(f"更新进程 {self.process_id} 连接信息失败: {e}")
    
    def _is_process_connection(self, five_tuple_key: str) -> bool:
        """检查连接是否属于当前进程"""
        if not self.process_id:
            return True  # 如果没有指定进程，显示所有连接
        
        # 定期更新进程连接信息
        if len(self.process_connections) == 0 or self.total_packets % 100 == 0:
            self._update_process_connections()
        
        return five_tuple_key in self.process_connections
        
    def parse_packet(self, packet, timestamp: float = None) -> Optional[Dict]:
        """解析单个数据包"""
        if not SCAPY_AVAILABLE:
            return None
        
        try:
            if timestamp is None:
                timestamp = time.time()
            
            # 提取基本信息
            packet_info = {
                'timestamp': timestamp,
                'size': len(packet),
                'raw_packet': packet
            }
            
            # 解析以太网层
            if packet.haslayer(Ether):
                eth = packet[Ether]
                packet_info['eth_src'] = eth.src
                packet_info['eth_dst'] = eth.dst
                packet_info['eth_type'] = eth.type
            
            # 解析IP层
            if packet.haslayer(IP):
                ip_info = self._parse_ip_layer(packet[IP])
                packet_info.update(ip_info)
            elif packet.haslayer(IPv6):
                ip_info = self._parse_ipv6_layer(packet[IPv6])
                packet_info.update(ip_info)
            else:
                return packet_info  # 非IP数据包
            
            # 解析传输层
            if packet.haslayer(TCP):
                transport_info = self._parse_tcp_layer(packet[TCP])
                packet_info.update(transport_info)
            elif packet.haslayer(UDP):
                transport_info = self._parse_udp_layer(packet[UDP])
                packet_info.update(transport_info)
            elif packet.haslayer(ICMP):
                transport_info = self._parse_icmp_layer(packet[ICMP])
                packet_info.update(transport_info)
            
            # 提取五元组
            five_tuple = self._extract_five_tuple(packet_info)
            if five_tuple:
                packet_info['five_tuple'] = five_tuple
                packet_info['five_tuple_key'] = five_tuple.key
            
            # 解析应用层数据
            if packet.haslayer(Raw):
                raw_data = packet[Raw]
                packet_info['payload_size'] = len(raw_data.load)
                packet_info['payload_preview'] = raw_data.load[:200]  # 前200字节
            
            return packet_info
            
        except Exception as e:
            print(f"解析数据包失败: {e}")
            return None
    
    def _parse_ip_layer(self, ip_layer) -> Dict:
        """解析IP层信息"""
        return {
            'src_ip': ip_layer.src,
            'dst_ip': ip_layer.dst,
            'ip_version': ip_layer.version,
            'ip_proto': ip_layer.proto,
            'ip_len': ip_layer.len,
            'ip_ttl': ip_layer.ttl,
            'ip_flags': ip_layer.flags,
            'ip_id': ip_layer.id
        }
    
    def _parse_ipv6_layer(self, ipv6_layer) -> Dict:
        """解析IPv6层信息"""
        return {
            'src_ip': ipv6_layer.src,
            'dst_ip': ipv6_layer.dst,
            'ip_version': 6,
            'ip_proto': ipv6_layer.nh,
            'ip_len': ipv6_layer.plen,
            'traffic_class': ipv6_layer.tc,
            'flow_label': ipv6_layer.fl,
            'hop_limit': ipv6_layer.hlim
        }
    
    def _parse_tcp_layer(self, tcp_layer) -> Dict:
        """解析TCP层信息"""
        flags = []
        if tcp_layer.flags.FIN:
            flags.append('FIN')
        if tcp_layer.flags.SYN:
            flags.append('SYN')
        if tcp_layer.flags.RST:
            flags.append('RST')
        if tcp_layer.flags.PSH:
            flags.append('PSH')
        if tcp_layer.flags.ACK:
            flags.append('ACK')
        if tcp_layer.flags.URG:
            flags.append('URG')
        
        return {
            'protocol': 'TCP',
            'src_port': tcp_layer.sport,
            'dst_port': tcp_layer.dport,
            'seq_number': tcp_layer.seq,
            'ack_number': tcp_layer.ack,
            'tcp_flags': flags,
            'tcp_window': tcp_layer.window,
            'tcp_urgptr': tcp_layer.urgptr,
            'tcp_options': tcp_layer.options
        }
    
    def _parse_udp_layer(self, udp_layer) -> Dict:
        """解析UDP层信息"""
        return {
            'protocol': 'UDP',
            'src_port': udp_layer.sport,
            'dst_port': udp_layer.dport,
            'udp_len': udp_layer.len,
            'udp_checksum': udp_layer.chksum
        }
    
    def _parse_icmp_layer(self, icmp_layer) -> Dict:
        """解析ICMP层信息"""
        return {
            'protocol': 'ICMP',
            'icmp_type': icmp_layer.type,
            'icmp_code': icmp_layer.code,
            'icmp_checksum': icmp_layer.chksum,
            'icmp_id': getattr(icmp_layer, 'id', 0),
            'icmp_seq': getattr(icmp_layer, 'seq', 0)
        }
    
    def _extract_five_tuple(self, packet_info: Dict) -> Optional[FiveTuple]:
        """从数据包信息中提取五元组"""
        try:
            src_ip = packet_info.get('src_ip', '')
            dst_ip = packet_info.get('dst_ip', '')
            protocol = packet_info.get('protocol', 'OTHER')
            src_port = packet_info.get('src_port', 0)
            dst_port = packet_info.get('dst_port', 0)
            
            if src_ip and dst_ip:
                return FiveTuple(src_ip, src_port, dst_ip, dst_port, protocol)
            
        except Exception as e:
            print(f"提取五元组失败: {e}")
        
        return None
    
    def add_packet(self, packet_info: Dict, direction: str = 'unknown'):
        """添加数据包到连接跟踪"""
        if not packet_info or 'five_tuple' not in packet_info:
            return
        
        five_tuple = packet_info['five_tuple']
        
        # 检查是否属于当前进程的连接
        if not self._is_process_connection(five_tuple.key):
            # 调试信息：记录被过滤的数据包
            if hasattr(self, '_debug_mode') and self._debug_mode:
                print(f"过滤数据包 - 进程 {self.process_id} 不匹配五元组: {five_tuple.key}")
            return  # 忽略不属于当前进程的数据包
        
        packet_info['direction'] = direction
        
        # 调试信息：记录数据包的五元组信息
        if hasattr(self, '_debug_mode') and self._debug_mode:
            print(f"添加数据包 - 五元组: {five_tuple.key}, 方向: {direction}")
        
        # 更新全局统计
        self.total_packets += 1
        self.total_bytes += packet_info.get('size', 0)
        protocol = packet_info.get('protocol', 'OTHER')
        self.protocol_stats[protocol] += 1
        
        # 查找或创建连接
        connection = self._get_or_create_connection(five_tuple)
        connection.add_packet(packet_info)
    
    def _get_or_create_connection(self, five_tuple: FiveTuple) -> ConnectionInfo:
        """获取或创建连接信息"""
        # 首先检查正向连接
        if five_tuple.key in self.connections:
            return self.connections[five_tuple.key]
        
        # 检查反向连接
        reverse_tuple = five_tuple.reverse()
        if reverse_tuple.key in self.connections:
            return self.connections[reverse_tuple.key]
        
        # 创建新连接
        connection = ConnectionInfo(five_tuple)
        self.connections[five_tuple.key] = connection
        return connection
    
    def get_connections(self) -> Dict[str, ConnectionInfo]:
        """获取所有连接"""
        if not self.process_id:
            return self.connections.copy()
        
        # 只返回属于当前进程的连接
        filtered_connections = {}
        for key, connection in self.connections.items():
            if self._is_process_connection(key):
                filtered_connections[key] = connection
        
        return filtered_connections
    
    def get_connection_by_key(self, key: str) -> Optional[ConnectionInfo]:
        """根据键获取连接"""
        return self.connections.get(key)
    
    def get_statistics(self) -> Dict:
        """获取解析统计信息"""
        return {
            'total_packets': self.total_packets,
            'total_bytes': self.total_bytes,
            'total_connections': len(self.connections),
            'protocol_stats': dict(self.protocol_stats),
            'active_connections': sum(1 for conn in self.connections.values() 
                                    if time.time() - conn.last_activity < 300)  # 5分钟内活跃
        }
    
    def clear_old_connections(self, max_age: int = 3600):
        """清理旧连接（默认1小时）"""
        current_time = time.time()
        old_keys = []
        
        for key, connection in self.connections.items():
            if current_time - connection.last_activity > max_age:
                old_keys.append(key)
        
        for key in old_keys:
            del self.connections[key]
        
        if old_keys:
            print(f"清理了 {len(old_keys)} 个旧连接")
    
    def parse_pcap_file(self, filename: str) -> List[Dict]:
        """解析PCAP文件"""
        if not SCAPY_AVAILABLE:
            print("Scapy 不可用，无法解析PCAP文件")
            return []
        
        try:
            packets = rdpcap(filename)
            parsed_packets = []
            
            for i, packet in enumerate(packets):
                packet_info = self.parse_packet(packet)
                if packet_info:
                    parsed_packets.append(packet_info)
                    # 添加到连接跟踪
                    self.add_packet(packet_info)
            
            print(f"成功解析 {len(parsed_packets)} 个数据包")
            return parsed_packets
            
        except Exception as e:
            print(f"解析PCAP文件失败: {e}")
            return []


# 测试代码
if __name__ == "__main__":
    # 测试数据包解析器
    parser = PacketParser()
    
    if SCAPY_AVAILABLE:
        # 创建测试数据包
        from scapy.all import IP, TCP
        
        test_packet = IP(src="192.168.1.1", dst="192.168.1.2") / TCP(sport=12345, dport=80, flags="S")
        
        # 解析数据包
        packet_info = parser.parse_packet(test_packet)
        if packet_info:
            print("解析结果:")
            for key, value in packet_info.items():
                if key != 'raw_packet':  # 跳过原始数据包
                    print(f"  {key}: {value}")
            
            # 添加到连接跟踪
            parser.add_packet(packet_info, 'outbound')
            
            # 获取统计信息
            stats = parser.get_statistics()
            print("\n统计信息:")
            for key, value in stats.items():
                print(f"  {key}: {value}")
    else:
        print("Scapy 不可用，跳过测试")

