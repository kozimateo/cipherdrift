from pathlib import Path

from cipherdrift import scan

SAMPLE = Path(__file__).parent.parent / "samples" / "vulnerable-app"


def test_sample_inventory():
    r = scan.run(str(SAMPLE), log=lambda m: None)
    algs = {f["algorithm"] for f in r["findings"]}
    for a in (
        "MD5",
        "SHA-1",
        "DES / 3DES",
        "ECB mode",
        "RSA < 2048 bits",
        "ECDSA / ECC",
        "TLS 1.0 / 1.1 / SSLv3",
        "Hard-coded key or secret",
    ):
        assert a in algs, a
    assert r["score"] < 50 and r["plan"][0]["risk"] == "broken"


def test_clean_code_scores_high(tmp_path):
    (tmp_path / "ok.py").write_text(
        "import hashlib, secrets\nh = hashlib.sha256(b'x')\nkey = secrets.token_bytes(32)\n"
    )
    r = scan.run(str(tmp_path), log=lambda m: None)
    assert r["score"] == 100 and not r["plan"]


def test_comments_are_not_scored(tmp_path):
    (tmp_path / "a.py").write_text('# we removed md5 last year\n"""\nmd5 used to live here\n"""\n')
    r = scan.run(str(tmp_path), log=lambda m: None)
    assert all(f["test_code"] for f in r["findings"]) and r["score"] == 100


def test_exports_are_valid_shapes():
    r = scan.run(str(SAMPLE), log=lambda m: None)
    assert r["cbom"]["specVersion"] == "1.6" and r["cbom"]["components"]
    assert r["sarif"]["version"] == "2.1.0" and r["sarif"]["runs"][0]["results"]
