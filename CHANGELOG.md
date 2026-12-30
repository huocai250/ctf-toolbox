# 更新日志

## v1.1.0（2026-12-31）

### 🧩 编解码扩展
- 新增 Base58/Base62、培根、Playfair、仿射、希尔 2x2、零宽字符、DNA、Quoted-Printable、Punycode

### 🔐 哈希与密码学扩展
- 哈希计算/识别/破解新增 MD4（纯 Python）、NTLM、MySQL、SHA-224/384、SHA3 全系、BLAKE2、CRC32/CRC64
- AES 新增 CTR/CFB/OFB 模式；新增 ChaCha20、TEA
- 新增 XOR 分析（密钥长度 IC、单字节爆破、逐列爆破）
- RSA 新增 dp 泄露攻击、Hastad CLI 入口、PEM/DER 公私钥解析
- 新增 ECDSA nonce 重用恢复私钥、MT19937 克隆预测（624 输出）

### 🗂️ 取证扩展
- JPEG EXIF 解析、ZIP 伪加密检测、APK/Office 识别提示
- PDF/SQLite/GIF/WAV 解析，校验和新增 CRC64

### 📚 速查与 GUI
- 新增密码学/逆向/Misc 速查（CLI + GUI 页签），GUI 编解码列表同步新类型
- 测试 9 组扩到 12 组，全部通过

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
