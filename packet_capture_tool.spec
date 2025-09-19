# -*- mode: python ; coding: utf-8 -*-

import sys
import os
from PyInstaller.utils.hooks import collect_data_files, collect_submodules

# 收集scapy的所有数据文件和子模块
scapy_datas = collect_data_files('scapy')
scapy_hiddenimports = collect_submodules('scapy')

# 收集PyQt5的数据文件
pyqt5_datas = collect_data_files('PyQt5')

block_cipher = None

a = Analysis(
    ['main.py'],
    pathex=[],
    binaries=[],
    datas=scapy_datas + pyqt5_datas,
    hiddenimports=[
        'PyQt5.sip',
        'PyQt5.QtCore',
        'PyQt5.QtGui', 
        'PyQt5.QtWidgets',
        'scapy.all',
        'scapy.layers.inet',
        'scapy.layers.l2',
        'scapy.sendrecv',
        'scapy.config',
        'scapy.route',
        'psutil',
        'numpy',
        'sklearn',
        'win32api',
        'win32gui',
        'win32process',
        'win32security',
        'win32service',
        'pywintypes',
        'wmi',
        'ctypes.wintypes',
        'socket',
        'threading',
        'queue',
        'datetime',
        'json',
        'sqlite3',
        'zlib',
        'gzip'
    ] + scapy_hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        'tkinter',
        'matplotlib',
        'IPython',
        'jupyter',
        'notebook',
        'pandas',
        'scipy'
    ],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name='PacketCaptureTool',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,  # 设为False以隐藏控制台窗口
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    uac_admin=True,  # 请求管理员权限
    uac_uiaccess=False,
    icon=None,  # 可以添加图标文件路径
    version=None,  # 可以添加版本信息文件
)

