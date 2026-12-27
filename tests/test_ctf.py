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


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"):
            fn()
            print("PASS", name)
    print("全部通过")
