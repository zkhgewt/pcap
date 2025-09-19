"""
数据存储模块
负责将捕获的数据包保存为PCAP文件
"""

import os
import threading
import time
import json
import sqlite3
from datetime import datetime
from typing import List, Dict, Optional, Any
from pathlib import Path

try:
    from scapy.all import wrpcap, rdpcap, PcapWriter
    SCAPY_AVAILABLE = True
except ImportError:
    print("警告: scapy 未安装，PCAP文件操作功能将不可用")
    SCAPY_AVAILABLE = False


class PcapFileManager:
    """PCAP文件管理器"""
    
    def __init__(self, base_dir: str = "captures"):
        self.base_dir = Path(base_dir)
        self.base_dir.mkdir(exist_ok=True)
        
        # 创建子目录
        self.pcap_dir = self.base_dir / "pcap"
        self.metadata_dir = self.base_dir / "metadata"
        self.pcap_dir.mkdir(exist_ok=True)
        self.metadata_dir.mkdir(exist_ok=True)
        
        # 活跃的PCAP写入器
        self.active_writers = {}  # {session_id: PcapWriter}
        self.file_metadata = {}  # {filename: metadata}
        
        # 线程锁
        self.lock = threading.Lock()
    
    def create_session(self, process_id: int, process_name: str, 
                      session_id: str = None) -> tuple[str, str]:
        """创建新的抓包会话"""
        if session_id is None:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            session_id = f"{process_name}_{process_id}_{timestamp}"
        
        # 生成文件名
        filename = f"{session_id}.pcap"
        filepath = self.pcap_dir / filename
        
        # 创建元数据
        metadata = {
            'session_id': session_id,
            'process_id': process_id,
            'process_name': process_name,
            'start_time': time.time(),
            'end_time': None,
            'packet_count': 0,
            'total_bytes': 0,
            'filepath': str(filepath),
            'filename': filename,
            'status': 'active'
        }
        
        with self.lock:
            self.file_metadata[filename] = metadata
            
            # 创建PCAP写入器
            if SCAPY_AVAILABLE:
                try:
                    writer = PcapWriter(str(filepath), append=False, sync=True)
                    self.active_writers[session_id] = writer
                except Exception as e:
                    print(f"创建PCAP写入器失败: {e}")
                    return None, None
        
        print(f"创建抓包会话: {session_id}")
        return session_id, str(filepath)
    
    def write_packet(self, session_id: str, packet) -> bool:
        """写入数据包到PCAP文件"""
        if not SCAPY_AVAILABLE:
            return False
        
        with self.lock:
            writer = self.active_writers.get(session_id)
            if writer is None:
                print(f"找不到会话 {session_id} 的写入器")
                return False
            
            try:
                writer.write(packet)
                
                # 更新元数据
                for metadata in self.file_metadata.values():
                    if metadata['session_id'] == session_id:
                        metadata['packet_count'] += 1
                        metadata['total_bytes'] += len(packet)
                        break
                
                return True
                
            except Exception as e:
                print(f"写入数据包失败: {e}")
                return False
    
    def close_session(self, session_id: str):
        """关闭抓包会话"""
        with self.lock:
            # 关闭写入器
            writer = self.active_writers.pop(session_id, None)
            if writer:
                try:
                    writer.close()
                except Exception as e:
                    print(f"关闭PCAP写入器失败: {e}")
            
            # 更新元数据
            for metadata in self.file_metadata.values():
                if metadata['session_id'] == session_id:
                    metadata['end_time'] = time.time()
                    metadata['status'] = 'completed'
                    break
        
        print(f"关闭抓包会话: {session_id}")
    
    def get_session_metadata(self, session_id: str) -> Optional[Dict]:
        """获取会话元数据"""
        for metadata in self.file_metadata.values():
            if metadata['session_id'] == session_id:
                return metadata.copy()
        return None
    
    def list_pcap_files(self) -> List[Dict]:
        """列出所有PCAP文件"""
        files = []
        for filepath in self.pcap_dir.glob("*.pcap"):
            filename = filepath.name
            metadata = self.file_metadata.get(filename, {})
            
            file_info = {
                'filename': filename,
                'filepath': str(filepath),
                'size': filepath.stat().st_size if filepath.exists() else 0,
                'created_time': filepath.stat().st_ctime if filepath.exists() else 0,
                'modified_time': filepath.stat().st_mtime if filepath.exists() else 0,
                **metadata
            }
            files.append(file_info)
        
        # 按创建时间排序
        files.sort(key=lambda x: x.get('start_time', 0), reverse=True)
        return files
    
    def delete_pcap_file(self, filename: str) -> bool:
        """删除PCAP文件"""
        try:
            filepath = self.pcap_dir / filename
            if filepath.exists():
                filepath.unlink()
            
            # 清理元数据
            with self.lock:
                self.file_metadata.pop(filename, None)
            
            print(f"删除PCAP文件: {filename}")
            return True
            
        except Exception as e:
            print(f"删除PCAP文件失败: {e}")
            return False
    
    def save_metadata(self):
        """保存元数据到文件"""
        try:
            metadata_file = self.metadata_dir / "pcap_metadata.json"
            with open(metadata_file, 'w', encoding='utf-8') as f:
                json.dump(self.file_metadata, f, indent=2, ensure_ascii=False)
        except Exception as e:
            print(f"保存元数据失败: {e}")
    
    def load_metadata(self):
        """从文件加载元数据"""
        try:
            metadata_file = self.metadata_dir / "pcap_metadata.json"
            if metadata_file.exists():
                with open(metadata_file, 'r', encoding='utf-8') as f:
                    self.file_metadata = json.load(f)
        except Exception as e:
            print(f"加载元数据失败: {e}")


class ConnectionDatabase:
    """连接信息数据库"""
    
    def __init__(self, db_path: str = "captures/connections.db"):
        self.db_path = db_path
        self.init_database()
    
    def init_database(self):
        """初始化数据库"""
        try:
            os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
            
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                
                # 创建连接表
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS connections (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        session_id TEXT NOT NULL,
                        process_id INTEGER NOT NULL,
                        five_tuple TEXT NOT NULL,
                        src_ip TEXT NOT NULL,
                        src_port INTEGER NOT NULL,
                        dst_ip TEXT NOT NULL,
                        dst_port INTEGER NOT NULL,
                        protocol TEXT NOT NULL,
                        start_time REAL NOT NULL,
                        end_time REAL,
                        packet_count INTEGER DEFAULT 0,
                        bytes_sent INTEGER DEFAULT 0,
                        bytes_received INTEGER DEFAULT 0,
                        total_bytes INTEGER DEFAULT 0,
                        status TEXT DEFAULT 'UNKNOWN',
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                    )
                """)
                
                # 创建数据包表
                cursor.execute("""
                    CREATE TABLE IF NOT EXISTS packets (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        connection_id INTEGER NOT NULL,
                        timestamp REAL NOT NULL,
                        size INTEGER NOT NULL,
                        direction TEXT NOT NULL,
                        tcp_flags TEXT,
                        seq_number INTEGER,
                        ack_number INTEGER,
                        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                        FOREIGN KEY (connection_id) REFERENCES connections (id)
                    )
                """)
                
                # 创建索引
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_five_tuple ON connections (five_tuple)")
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_session ON connections (session_id)")
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_process ON connections (process_id)")
                cursor.execute("CREATE INDEX IF NOT EXISTS idx_timestamp ON packets (timestamp)")
                
                conn.commit()
                
        except Exception as e:
            print(f"初始化数据库失败: {e}")
    
    def insert_connection(self, connection_data: Dict) -> Optional[int]:
        """插入连接记录"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                
                cursor.execute("""
                    INSERT INTO connections (
                        session_id, process_id, five_tuple, src_ip, src_port,
                        dst_ip, dst_port, protocol, start_time, packet_count,
                        bytes_sent, bytes_received, total_bytes, status
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    connection_data.get('session_id', ''),
                    connection_data.get('process_id', 0),
                    connection_data.get('five_tuple', ''),
                    connection_data.get('src_ip', ''),
                    connection_data.get('src_port', 0),
                    connection_data.get('dst_ip', ''),
                    connection_data.get('dst_port', 0),
                    connection_data.get('protocol', ''),
                    connection_data.get('start_time', time.time()),
                    connection_data.get('packet_count', 0),
                    connection_data.get('bytes_sent', 0),
                    connection_data.get('bytes_received', 0),
                    connection_data.get('total_bytes', 0),
                    connection_data.get('status', 'UNKNOWN')
                ))
                
                connection_id = cursor.lastrowid
                conn.commit()
                return connection_id
                
        except Exception as e:
            print(f"插入连接记录失败: {e}")
            return None
    
    def update_connection(self, connection_id: int, update_data: Dict):
        """更新连接记录"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                
                set_clauses = []
                values = []
                
                for key, value in update_data.items():
                    if key in ['packet_count', 'bytes_sent', 'bytes_received', 
                              'total_bytes', 'status', 'end_time']:
                        set_clauses.append(f"{key} = ?")
                        values.append(value)
                
                if set_clauses:
                    values.append(connection_id)
                    sql = f"UPDATE connections SET {', '.join(set_clauses)} WHERE id = ?"
                    cursor.execute(sql, values)
                    conn.commit()
                    
        except Exception as e:
            print(f"更新连接记录失败: {e}")
    
    def insert_packet(self, packet_data: Dict) -> Optional[int]:
        """插入数据包记录"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                
                cursor.execute("""
                    INSERT INTO packets (
                        connection_id, timestamp, size, direction,
                        tcp_flags, seq_number, ack_number
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (
                    packet_data.get('connection_id', 0),
                    packet_data.get('timestamp', time.time()),
                    packet_data.get('size', 0),
                    packet_data.get('direction', 'unknown'),
                    ','.join(packet_data.get('tcp_flags', [])),
                    packet_data.get('seq_number'),
                    packet_data.get('ack_number')
                ))
                
                packet_id = cursor.lastrowid
                conn.commit()
                return packet_id
                
        except Exception as e:
            print(f"插入数据包记录失败: {e}")
            return None
    
    def get_connections_by_session(self, session_id: str) -> List[Dict]:
        """获取会话的所有连接"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.cursor()
                
                cursor.execute("""
                    SELECT * FROM connections 
                    WHERE session_id = ? 
                    ORDER BY start_time DESC
                """, (session_id,))
                
                connections = []
                for row in cursor.fetchall():
                    connections.append(dict(row))
                
                return connections
                
        except Exception as e:
            print(f"查询连接记录失败: {e}")
            return []
    
    def get_connection_packets(self, connection_id: int) -> List[Dict]:
        """获取连接的所有数据包"""
        try:
            with sqlite3.connect(self.db_path) as conn:
                conn.row_factory = sqlite3.Row
                cursor = conn.cursor()
                
                cursor.execute("""
                    SELECT * FROM packets 
                    WHERE connection_id = ? 
                    ORDER BY timestamp
                """, (connection_id,))
                
                packets = []
                for row in cursor.fetchall():
                    packets.append(dict(row))
                
                return packets
                
        except Exception as e:
            print(f"查询数据包记录失败: {e}")
            return []
    
    def cleanup_old_records(self, days: int = 30):
        """清理旧记录"""
        try:
            cutoff_time = time.time() - (days * 24 * 3600)
            
            with sqlite3.connect(self.db_path) as conn:
                cursor = conn.cursor()
                
                # 删除旧的数据包记录
                cursor.execute("DELETE FROM packets WHERE timestamp < ?", (cutoff_time,))
                
                # 删除旧的连接记录
                cursor.execute("DELETE FROM connections WHERE start_time < ?", (cutoff_time,))
                
                conn.commit()
                print(f"清理了 {days} 天前的记录")
                
        except Exception as e:
            print(f"清理旧记录失败: {e}")


class StorageManager:
    """存储管理器"""
    
    def __init__(self, base_dir: str = "captures"):
        self.pcap_manager = PcapFileManager(base_dir)
        self.db = ConnectionDatabase(os.path.join(base_dir, "connections.db"))
        
        # 加载元数据
        self.pcap_manager.load_metadata()
    
    def start_capture_session(self, process_id: int, process_name: str) -> tuple[str, str]:
        """开始抓包会话"""
        return self.pcap_manager.create_session(process_id, process_name)
    
    def write_packet(self, session_id: str, packet, packet_data: Dict = None) -> bool:
        """写入数据包"""
        success = self.pcap_manager.write_packet(session_id, packet)
        
        # 如果提供了数据包数据，也存储到数据库
        if success and packet_data:
            self.db.insert_packet(packet_data)
        
        return success
    
    def end_capture_session(self, session_id: str):
        """结束抓包会话"""
        self.pcap_manager.close_session(session_id)
        self.pcap_manager.save_metadata()
    
    def get_pcap_files(self) -> List[Dict]:
        """获取所有PCAP文件"""
        return self.pcap_manager.list_pcap_files()
    
    def delete_pcap_file(self, filename: str) -> bool:
        """删除PCAP文件"""
        return self.pcap_manager.delete_pcap_file(filename)
    
    def save_connection_info(self, session_id: str, connection_info: Dict) -> Optional[int]:
        """保存连接信息"""
        connection_data = {
            'session_id': session_id,
            **connection_info
        }
        return self.db.insert_connection(connection_data)
    
    def get_session_connections(self, session_id: str) -> List[Dict]:
        """获取会话连接"""
        return self.db.get_connections_by_session(session_id)
    
    def cleanup_old_data(self, days: int = 30):
        """清理旧数据"""
        self.db.cleanup_old_records(days)


# 测试代码
if __name__ == "__main__":
    # 测试存储管理器
    storage = StorageManager("test_captures")
    
    # 测试创建会话
    session_id, filepath = storage.start_capture_session(1234, "TestProcess")
    if session_id:
        print(f"创建会话: {session_id}")
        print(f"文件路径: {filepath}")
        
        # 测试保存连接信息
        connection_info = {
            'process_id': 1234,
            'five_tuple': '192.168.1.1:12345-192.168.1.2:80-TCP',
            'src_ip': '192.168.1.1',
            'src_port': 12345,
            'dst_ip': '192.168.1.2',
            'dst_port': 80,
            'protocol': 'TCP',
            'start_time': time.time(),
            'packet_count': 100,
            'total_bytes': 1024
        }
        
        conn_id = storage.save_connection_info(session_id, connection_info)
        print(f"保存连接信息: {conn_id}")
        
        # 结束会话
        storage.end_capture_session(session_id)
        
        # 列出文件
        files = storage.get_pcap_files()
        print(f"PCAP文件列表: {len(files)} 个文件")
        for file_info in files:
            print(f"  {file_info['filename']} - {file_info.get('packet_count', 0)} 个数据包")
    
    else:
        print("创建会话失败")

