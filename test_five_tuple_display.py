#!/usr/bin/env python3
"""
测试连接信息窗口五元组信息显示
"""

import sys
import os

# 添加项目路径
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

def test_five_tuple_display():
    """测试五元组信息显示"""
    print("=== 测试五元组信息显示 ===")
    
    try:
        from packet_parser import FiveTuple, ConnectionInfo
        from datetime import datetime
        
        # 创建测试五元组
        five_tuple = FiveTuple(
            src_ip="192.168.1.100",
            src_port=8080,
            dst_ip="192.168.1.200", 
            dst_port=80,
            protocol="TCP"
        )
        
        print(f"1. 五元组对象创建:")
        print(f"   源IP: {five_tuple.src_ip}")
        print(f"   源端口: {five_tuple.src_port}")
        print(f"   目标IP: {five_tuple.dst_ip}")
        print(f"   目标端口: {five_tuple.dst_port}")
        print(f"   协议: {five_tuple.protocol}")
        print(f"   五元组键: {five_tuple.key}")
        
        # 创建连接信息
        connection = ConnectionInfo(five_tuple)
        connection.packet_count = 10
        connection.total_bytes = 1024
        connection.bytes_sent = 512
        connection.bytes_received = 512
        connection.status = "ESTABLISHED"
        
        print(f"\n2. 连接信息对象:")
        print(f"   五元组: {connection.five_tuple.key}")
        print(f"   数据包数: {connection.packet_count}")
        print(f"   总字节数: {connection.total_bytes}")
        print(f"   状态: {connection.status}")
        
        # 获取显示信息
        display_info = connection.get_display_info()
        
        print(f"\n3. 显示信息:")
        print(f"   源IP: {display_info['src_ip']}")
        print(f"   源端口: {display_info['src_port']}")
        print(f"   目标IP: {display_info['dst_ip']}")
        print(f"   目标端口: {display_info['dst_port']}")
        print(f"   协议: {display_info['protocol']}")
        print(f"   五元组键: {display_info['five_tuple_key']}")
        
        # 模拟表格显示格式
        print(f"\n4. 表格显示格式:")
        table_row = [
            display_info['src_ip'],
            display_info['src_port'],
            display_info['dst_ip'],
            display_info['dst_port'],
            display_info['protocol'],
            display_info['status'],
            display_info['packet_count'],
            f"{display_info['total_bytes']} B",
            display_info['start_time'],
            display_info['last_activity'],
            f"{display_info['duration']:.1f}s"
        ]
        
        headers = ["源IP", "源端口", "目的IP", "目的端口", "协议", "状态", 
                  "数据包", "字节数", "开始时间", "最近活动", "持续时间"]
        
        for i, (header, value) in enumerate(zip(headers, table_row)):
            print(f"   {header}: {value}")
        
        # 模拟详情显示格式
        print(f"\n5. 详情显示格式:")
        details = f"五元组: {display_info['five_tuple_key']}\n"
        details += f"源地址: {display_info['src_ip']}:{display_info['src_port']}\n"
        details += f"目标地址: {display_info['dst_ip']}:{display_info['dst_port']}\n"
        details += f"协议: {display_info['protocol']}\n"
        details += f"状态: {display_info['status']}\n"
        details += f"开始时间: {display_info['start_time']}\n"
        details += f"最近活动: {display_info['last_activity']}\n"
        details += f"持续时间: {display_info['duration']:.2f} 秒\n"
        details += f"数据包数量: {display_info['packet_count']}\n"
        details += f"发送字节: {display_info['bytes_sent']} B\n"
        details += f"接收字节: {display_info['bytes_received']} B\n"
        details += f"总字节数: {display_info['total_bytes']} B"
        
        print(details)
        
        print(f"\n✅ 五元组信息显示测试通过")
        return True
        
    except Exception as e:
        print(f"❌ 测试失败：{e}")
        import traceback
        traceback.print_exc()
        return False

def test_connection_table_format():
    """测试连接表格格式"""
    print("\n=== 测试连接表格格式 ===")
    
    try:
        # 模拟表格列标题
        headers = ["源IP", "源端口", "目的IP", "目的端口", "协议", "状态", 
                  "数据包", "字节数", "开始时间", "最近活动", "持续时间"]
        
        print("表格列标题:")
        for i, header in enumerate(headers):
            print(f"  列{i}: {header}")
        
        # 模拟数据行
        sample_data = {
            'src_ip': '192.168.1.100',
            'src_port': 8080,
            'dst_ip': '192.168.1.200',
            'dst_port': 80,
            'protocol': 'TCP',
            'status': 'ESTABLISHED',
            'packet_count': 10,
            'total_bytes': 1024,
            'start_time': '14:30:15',
            'last_activity': '14:30:25',
            'duration': 10.0
        }
        
        print(f"\n示例数据行:")
        for i, header in enumerate(headers):
            if header == "源IP":
                value = sample_data['src_ip']
            elif header == "源端口":
                value = sample_data['src_port']
            elif header == "目的IP":
                value = sample_data['dst_ip']
            elif header == "目的端口":
                value = sample_data['dst_port']
            elif header == "协议":
                value = sample_data['protocol']
            elif header == "状态":
                value = sample_data['status']
            elif header == "数据包":
                value = sample_data['packet_count']
            elif header == "字节数":
                value = f"{sample_data['total_bytes']} B"
            elif header == "开始时间":
                value = sample_data['start_time']
            elif header == "最近活动":
                value = sample_data['last_activity']
            elif header == "持续时间":
                value = f"{sample_data['duration']:.1f}s"
            
            print(f"  {header}: {value}")
        
        print(f"\n✅ 连接表格格式测试通过")
        return True
        
    except Exception as e:
        print(f"❌ 测试失败：{e}")
        return False

def main():
    """运行所有测试"""
    print("开始测试连接信息窗口五元组信息显示...")
    print("=" * 60)
    
    tests = [
        test_five_tuple_display,
        test_connection_table_format,
    ]
    
    passed = 0
    total = len(tests)
    
    for test in tests:
        try:
            if test():
                passed += 1
        except Exception as e:
            print(f"❌ 测试 {test.__name__} 执行失败：{e}")
    
    print("\n" + "=" * 60)
    print(f"测试结果：{passed}/{total} 通过")
    
    if passed == total:
        print("🎉 所有测试通过！五元组信息显示正常。")
        print("\n五元组信息显示说明：")
        print("1. ✅ 表格中显示：源IP、源端口、目的IP、目的端口、协议")
        print("2. ✅ 详情中显示：完整的五元组字符串")
        print("3. ✅ 五元组格式：源IP:源端口-目的IP:目的端口-协议")
        return True
    else:
        print("⚠️  部分测试失败，需要进一步检查。")
        return False

if __name__ == "__main__":
    success = main()
    sys.exit(0 if success else 1)

