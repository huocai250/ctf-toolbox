# 更新日志

## v1.0.0（2026-12-27）

首个正式版。Python 命令行 + GUI 双模式，单文件 `ctf.py`，零第三方依赖
（图片 LSB 需 Pillow，可选），纯本地运行。

### 🧩 编解码与智能分析
- Base64/32/85/16、Hex、URL、Unicode、HTML 实体、摩斯、凯撒（爆破 25）、
  栅栏、维吉尼亚、ROT13、二进制/八进制/十进制、Atbash、异或、Brainfuck、反转
- 多层编码自动剥 `auto`（BFS 试 14 种编码，输出最优链）
- Flag 扫描（含 UTF-16）、IOC 提取、字母频率 + 重合指数 IC
- JWT 解析、Cookie 分析

### 🔐 密码学
- 哈希识别 / 计算 / 字典破解（内置弱口令，支持自定义大字典）
- RSA：算 n/φ/d、加解密、试除/Fermat/Pollard Rho 分解、
  Wiener、共模、小指数开根、Hastad 广播攻击
- AES ECB/CBC（纯 Python，FIPS-197 向量验证）、RC4
- 中国剩余定理

### 🗂️ 文件与取证
- 文件头识别（20+ magic）、熵分析、嵌入文件扫描（binwalk 式）
- PNG 块/CRC/IEND 附加、JPEG 段/EOI 附加、ZIP 条目/注释/加密标志
- ELF/PE 头解析、pcap 统计、校验和 MD5/SHA1/SHA256/CRC32
- 图片 LSB 提取、strings（ASCII + UTF-16）
- 日志分析：IP/状态码/路径 Top、可疑请求、flag 提取

### 📚 速查
- SQL 注入/XSS、SSTI、SSRF、文件上传、Web 进阶（JWT/XXE/反序列化等）
- Pwn（checksec/ROP/libc/格式化字符串）、取证（volatility/Wireshark/隐写）
- 端口服务、常用命令，均可关键词过滤

### 🖥️ 双模式
- CLI 29 个子命令；GUI tkinter 多页签，与 CLI 共用同一套逻辑
- `python ctf.py --version` 输出 `ctf-toolbox v1.0.0`
