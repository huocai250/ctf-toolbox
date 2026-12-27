# 🔥 火柴 CTF 全能工具

![version](https://img.shields.io/badge/version-v1.0.0-orange)

Python 命令行 + GUI 双模式，纯本地运行，零第三方依赖（图片 LSB 需 Pillow，可选）。
单文件 `ctf.py`，约 1500 行。当前版本 **v1.0.0**（2026-12-27），更新记录见 [CHANGELOG.md](CHANGELOG.md)。

## 功能清单

- **编解码**：Base64/32/85/16、Hex、URL、Unicode、HTML 实体、摩斯、凯撒爆破、栅栏、维吉尼亚、ROT13、二进制/八进制/十进制、Atbash、异或、Brainfuck、反转
- **智能分析**：多层编码自动剥、Flag 扫描、IOC 提取、字母频率/IC、JWT 解析、Cookie 分析
- **密码学**：哈希识别/计算/字典破解；RSA 分解（试除/Fermat/Pollard）与 Wiener/共模/小指数/Hastad 攻击；AES ECB/CBC、RC4、中国剩余定理
- **文件取证**：文件头/熵/嵌入扫描，PNG/JPEG/ZIP/ELF/PE/pcap 解析，校验和，图片 LSB、strings，日志分析
- **速查**：SQLi/XSS、SSTI、SSRF、文件上传、Web 进阶、Pwn、取证、端口、命令
- **杂项**：进制转换、时间戳、IP/CIDR 计算

## 运行

```bash
python ctf.py            # 启动 GUI（tkinter）
python ctf.py gui        # 同上
python ctf.py --help     # CLI 帮助
```

## CLI 子命令

| 命令 | 说明 | 示例 |
|---|---|---|
| `codec` | 编解码：Base64/32/85、Hex、URL、Unicode、HTML 实体、摩斯、凯撒、栅栏、维吉尼亚、ROT13、二进制、八进制、十进制、Atbash、异或、Brainfuck、反转 | `python ctf.py codec b64 -d ZmxhZ3t0ZXN0fQ==` |
| `auto` | 多层编码自动剥（BFS 试常见编码，输出最优链） | `python ctf.py auto Wm14aFozdDBaWE4wZlE9PQ==` |
| `hash` | 哈希识别 / 计算 / 字典破解 | `python ctf.py hash crack 5d41402abc4b2a76b9719d911017c592` |
| `rsa` | 算 n/φ/d、加解密、试除/Fermat/Pollard 分解、Wiener、共模、小指数开根 | `python ctf.py rsa --wiener --e <e> --n <n> --c <c>` |
| `aes` | AES ECB/CBC 加解密（纯 Python 实现，FIPS-197 向量验证） | `python ctf.py aes enc flag{x} -k 0123456789abcdef` |
| `rc4` | RC4 加解密 | `python ctf.py rc4 enc hello -k key` |
| `jwt` | JWT 解析（alg=none/kid/exp 提示） | `python ctf.py jwt <token>` |
| `cookie` | Cookie 分析（HttpOnly/Secure/SameSite/疑似 JWT） | `python ctf.py cookie "sid=abc; HttpOnly"` |
| `fileinfo` | 文件头识别、熵、嵌入扫描、PNG 块/CRC、JPEG 段、ZIP 条目、ELF/PE 头、pcap 统计 | `python ctf.py fileinfo a.png` |
| `flagscan` | 扫描文本/文件中的 flag（含 UTF-16） | `python ctf.py flagscan dump.bin` |
| `checksum` | MD5/SHA1/SHA256/CRC32 | `python ctf.py checksum a.zip` |
| `log` | 日志分析：IP、状态码、路径、可疑请求、flag | `python ctf.py log access.log` |
| `stego` | 图片 LSB 提取 / strings | `python ctf.py stego lsb img.png` |
| `ioc` | IOC 提取：URL/邮箱/IP/域名/哈希/flag/手机号 | `python ctf.py ioc "mail a@b.com"` |
| `freq` | 字母频率 + 重合指数 IC | `python ctf.py freq "cipher text..."` |
| `radix` / `time` / `ip` / `crt` | 进制转换 / 时间戳 / IP-CIDR 计算 / 中国剩余定理 | `python ctf.py ip 192.168.1.0/24` |
| `payload` `ssti` `ssrf` `upload` `web` | Web 速查：SQLi/XSS、SSTI、SSRF、文件上传、JWT/XXE/反序列化等 | `python ctf.py ssti jinja` |
| `pwn` / `forensics` | Pwn 速查（checksec/ROP/libc/格式化字符串）/ 取证速查（volatility/Wireshark/隐写） | `python ctf.py pwn rop` |
| `ports` / `cmd` | 端口服务 / 命令速查 | `python ctf.py ports 3306` |

凯撒爆破：`python ctf.py codec caesar --brute "Khoor Zruog"`
异或：`python ctf.py codec xor -k key flag`（输出 hex，`-d` 解密；`-k 0xNN` 单字节）
哈希大字典：`python ctf.py hash crack <hash> -w rockyou.txt`
共模攻击：`python ctf.py rsa --common --n <n> --e <e1> --c <c1> --e2 <e2> --c2 <c2>`
小指数：`python ctf.py rsa --small-e --e 3 --c <c>`

## GUI

tkinter 页签：编解码 / 哈希 / RSA（含 Wiener/Fermat/Pollard）/ 日志分析 / 图片隐写 /
智能分析（多层解码/Flag/IOC/频率/JWT/Cookie）/ 文件分析 / 杂项（IP/时间戳/进制）/
Payload / SSTI / SSRF / 上传 / Pwn / 取证 / Web 进阶 / 端口 / 命令，与 CLI 共用同一套逻辑。

## 测试

```bash
python tests/test_ctf.py     # 9 组测试，零依赖
python -m pytest tests/ -q   # 有 pytest 时
```

仅供学习与授权安全测试。
