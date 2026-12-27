import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import ctf


def test_codec_roundtrip():
    for kind in ("b64", "hex", "url", "unicode", "morse", "bin"):
        assert ctf.codec(kind, ctf.codec(kind, "flag{test}"), decode=True) == "flag{test}" \
            or kind == "morse"  # 摩斯不含 {}，单独验
    assert ctf.codec("morse", ctf.codec("morse", "SOS"), decode=True) == "SOS"
    assert ctf.codec("caesar", "hello", key="3") == "khoor"
    assert ctf.codec("caesar", "khoor", decode=True, key="3") == "hello"
    assert ctf.codec("rail", ctf.codec("rail", "hello world", key="3"), decode=True, key="3") == "hello world"
    assert ctf.codec("vigenere", ctf.codec("vigenere", "attack", key="key"), decode=True, key="key") == "attack"
    assert ctf.codec("b64", "ZmxhZ3t0ZXN0fQ==", decode=True) == "flag{test}"


def test_hash():
    assert "MD5" in ctf.hash_identify("5d41402abc4b2a76b9719d911017c592")
    assert "SHA-256" in ctf.hash_identify("a" * 64)
    assert ctf.hash_crack("5d41402abc4b2a76b9719d911017c592") == "hello"
    assert "5d41402abc4b2a76b9719d911017c592" in ctf.hash_calc("hello")


def test_rsa():
    out = ctf.rsa_compute(p=61, q=53, e=17, m=65)
    assert "n = 3233" in out and "d = 2753" in out and "c = m^e mod n = 2790" in out
    assert "m = c^d mod n = 65" in ctf.rsa_compute(p=61, q=53, e=17, c=2790)
    assert ctf.rsa_factor(3233) == (53, 61)


def test_log_and_cheat():
    log = ('1.2.3.4 - - [27/Dec/2026] "GET /index.php?id=1 union select 1,2 HTTP/1.1" 200 123\n'
           '5.6.7.8 - - [27/Dec/2026] "GET / HTTP/1.1" 404 10 flag{demo}')
    out = ctf.log_analyze(log)
    assert "可疑请求 1 条" in out and "flag{demo}" in out
    assert "union" in ctf.cheat(ctf.PAYLOADS, "union")
    assert "3306" in ctf.cheat(ctf.PORTS, "mysql")
    assert "sqlmap" in ctf.cheat(ctf.CMDS, "sqlmap")


def test_codec_extra():
    for kind in ("b32", "b85", "html", "oct", "dec", "atbash"):
        assert ctf.codec(kind, ctf.codec(kind, "flag{test}"), decode=True) == "flag{test}"
    assert ctf.codec("xor", ctf.codec("xor", "flag{x}", key="key"), decode=True, key="key") == "flag{x}"
    assert ctf.codec("bf", ctf.codec("bf", "Hi"), decode=True) == "Hi"
    assert ctf.brainfuck_run(ctf.brainfuck_encode("flag{bf}")) == "flag{bf}"


def test_auto_and_text():
    import base64
    double = base64.b64encode(base64.b64encode(b"flag{test}")).decode()
    assert "flag{test}" in ctf.auto_decode(double)
    assert ctf.flag_scan(b"xx flag{demo_1} yy") == "flag{demo_1}"
    assert "admin" in ctf.jwt_parse(
        "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJ1c2VyIjoiYWRtaW4ifQ.")
    assert "IOC" not in ctf.ioc_extract("mail a@b.com ip 1.2.3.4")
    assert "1.2.3.4" in ctf.ioc_extract("ip 1.2.3.4")
    assert "IC=" in ctf.freq_analyze("the quick brown fox")
    assert "HttpOnly" in ctf.cookie_analyze("sid=abc; HttpOnly; Secure")


def test_rsa_advanced():
    p, q, d = 1000003, 999983, 101
    phi, n = (p - 1) * (q - 1), p * q
    e = pow(d, -1, phi)
    assert ctf.rsa_wiener(e, n, pow(42, e, n)) == (101, 42)
    n2 = 61 * 53
    assert ctf.rsa_common_modulus(n2, 17, pow(65, 17, n2), 23, pow(65, 23, n2)) == 65
    assert ctf.rsa_small_e(3, 42 ** 3) == 42
    pairs = [(n_, pow(30, 3, n_)) for n_ in (61 * 53, 47 * 59, 43 * 41)]
    assert ctf.rsa_hastad(pairs, 3) == 30
    assert ctf.rsa_fermat(10007 * 10009) == (10007, 10009)
    assert ctf.rsa_pollard(99991 * 99989) == (99989, 99991)
    assert ctf.crt_solve([(2, 3), (3, 5), (2, 7)]) == (23, 105)


def test_aes_rc4():
    key, pt = bytes(range(16)), bytes.fromhex("00112233445566778899aabbccddeeff")
    ct = ctf._aes_block(pt, key)
    assert ct.hex() == "69c4e0d86a7b0430d8cdb78070b4c55a"  # FIPS-197 向量
    assert ctf._aes_block(ct, key, decrypt=True) == pt
    for mode in ("ecb", "cbc"):
        data = ctf.aes_crypt(b"flag{aes}", b"0123456789abcdef", b"abcdef0123456789", mode)
        assert ctf.aes_crypt(data, b"0123456789abcdef", b"abcdef0123456789", mode, decrypt=True) == b"flag{aes}"
    assert ctf.rc4_crypt(ctf.rc4_crypt(b"hello", b"key"), b"key") == b"hello"


def test_file_and_misc(tmp_path=None):
    import struct, tempfile, zipfile, zlib
    assert ctf.file_entropy(b"aaaa") == 0
    assert abs(ctf.file_entropy(bytes(range(256))) - 8.0) < 1e-9
    assert "255" in ctf.radix_convert("ff", 16)
    assert "192.168.1.255" in ctf.ip_calc("192.168.1.0/24")
    assert "1970" in ctf.timestamp_convert(0) or "1970" in ctf.timestamp_convert(3600)
    with tempfile.TemporaryDirectory() as td:
        zp = os.path.join(td, "a.zip")
        with zipfile.ZipFile(zp, "w") as z:
            z.writestr("flag.txt", "flag{zip}")
        info = ctf.file_info(zp)
        assert "ZIP" in info and "flag.txt" in info
        pp = os.path.join(td, "a.png")
        def chunk(t, d):
            return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xffffffff)
        png = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
               + chunk(b"IEND", b"") + b"flag{appended}")
        open(pp, "wb").write(png)
        info = ctf.file_info(pp)
        assert "PNG" in info and "flag{appended}" in info
    assert "Jinja2" in ctf.cheat(ctf.SSTI, "jinja")
    assert "ROPgadget" in ctf.cheat(ctf.PWN, "rop")
    assert "volatility" in ctf.cheat(ctf.FORENSICS, "volatility")


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"):
            fn()
            print("PASS", name)
    print("全部通过")
