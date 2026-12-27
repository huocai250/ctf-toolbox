# 🔥 火柴 CTF 全能工具

Python 命令行 + GUI 双模式，纯本地运行，零第三方依赖（图片 LSB 需 Pillow，可选）。

## 运行

```bash
python ctf.py            # 启动 GUI（tkinter）
python ctf.py gui        # 同上
python ctf.py --help     # CLI 帮助
```

## CLI 子命令

| 命令 | 说明 | 示例 |
|---|---|---|
| `codec` | 编码/解码：Base64/Hex/URL/Unicode/摩斯/凯撒/栅栏/维吉尼亚/ROT13/二进制/反转 | `python ctf.py codec b64 -d ZmxhZ3t0ZXN0fQ==` |
| `hash` | 哈希识别 / 计算 / 字典破解 | `python ctf.py hash crack 5d41402abc4b2a76b9719d911017c592` |
| `rsa` | 算 n/φ/d、加解密、分解小 n | `python ctf.py rsa --p 61 --q 53 --e 17 --m 65` |
| `log` | 日志/流量分析：IP、状态码、路径、可疑请求、flag | `python ctf.py log access.log` |
| `stego` | 图片 LSB 提取 / strings | `python ctf.py stego lsb img.png` |
| `payload` | SQL 注入 / XSS payload 速查 | `python ctf.py payload union` |
| `ports` | 端口服务速查 | `python ctf.py ports 3306` |
| `cmd` | 命令速查 | `python ctf.py cmd sqlmap` |

凯撒爆破：`python ctf.py codec caesar --brute "Khoor Zruog"`
维吉尼亚：`python ctf.py codec vigenere -k key "hello"`（`-d` 解密）
栅栏：`python ctf.py codec rail -k 3 "hello world"`（`-d` 解密）
哈希大字典：`python ctf.py hash crack <hash> -w rockyou.txt`

## GUI

tkinter 八个页签：编解码 / 哈希 / RSA / 日志分析 / 图片隐写 / Payload / 端口 / 命令，与 CLI 共用同一套逻辑。

## 测试

```bash
python -m pytest tests/ -q   # 或 python tests/test_ctf.py
```

仅供学习与授权安全测试。
