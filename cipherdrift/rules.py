"""What Cipherdrift looks for. Each rule: id, algorithm, primitive, risk, pattern, languages, replacement.

risk:  broken   - practically broken today (MD5, SHA-1 signatures, DES, RC4, ECB, TLS 1.0)
       quantum  - safe today, broken by a large quantum computer (RSA, ECC, DH): harvest-now-decrypt-later
       weak     - reduced margin (AES-128 under Grover, SHA-224, small keys, short IVs)
       ok       - modern and agile enough (AES-256-GCM, SHA-256+, ChaCha20, Argon2)
       pqc      - post-quantum already in use (ML-KEM, ML-DSA, SLH-DSA)
"""

import re

R = re.I
PQ_KEM = "ML-KEM-768 (FIPS 203), hybrid X25519MLKEM768 during transition"
PQ_SIG = (
    "ML-DSA-65 (FIPS 204) or SLH-DSA (FIPS 205); keep a hybrid signature while verifiers upgrade"
)

RULES = [
    # hashes
    (
        "md5",
        "MD5",
        "hash",
        "broken",
        r"\bmd5\b|MD5\(|MessageDigest\.getInstance\(\s*\"MD5\"|createHash\(\s*['\"]md5|hashlib\.md5|crypto/md5|Digest::MD5",
        "SHA-256 or BLAKE2b; for passwords use Argon2id",
    ),
    (
        "sha1",
        "SHA-1",
        "hash",
        "broken",
        r"\bsha-?1\b(?!\d)|hashlib\.sha1|createHash\(\s*['\"]sha1|crypto/sha1|\"SHA-?1\"|SHA1\(|Digest::SHA1",
        "SHA-256 / SHA-3-256 (HMAC-SHA1 is still acceptable, but plan the switch)",
    ),
    ("sha224", "SHA-224", "hash", "weak", r"sha-?224", "SHA-256 or SHA-384"),
    (
        "sha2",
        "SHA-2 (256/384/512)",
        "hash",
        "ok",
        r"sha-?(256|384|512)\b|hashlib\.sha(256|384|512)|crypto/sha(256|512)",
        None,
    ),
    ("sha3", "SHA-3", "hash", "ok", r"sha3[-_]?(224|256|384|512)|keccak", None),
    ("blake", "BLAKE2/3", "hash", "ok", r"blake2[bs]|blake3", None),
    # password hashing / kdf
    (
        "pbkdf2low",
        "PBKDF2 (low iterations)",
        "kdf",
        "weak",
        r"pbkdf2[^\n]{0,80}\b([1-9]\d{0,3}|[1-9]\d{4})\b(?!\d)",
        "Argon2id, or PBKDF2-HMAC-SHA256 with ≥600,000 iterations",
    ),
    ("bcrypt", "bcrypt", "kdf", "ok", r"\bbcrypt\b", None),
    ("argon2", "Argon2", "kdf", "ok", r"argon2", None),
    ("scrypt", "scrypt", "kdf", "ok", r"\bscrypt\b", None),
    # symmetric
    (
        "des",
        "DES / 3DES",
        "cipher",
        "broken",
        r"\b(triple)?des(ede)?3?\b(?!c)|DES/|TripleDES|3DES|des-ede|crypto/des|Cipher\.getInstance\(\s*\"DESede",
        "AES-256-GCM or ChaCha20-Poly1305",
    ),
    ("rc4", "RC4", "cipher", "broken", r"\brc4\b|arcfour|ARC4", "AES-256-GCM or ChaCha20-Poly1305"),
    ("blowfish", "Blowfish", "cipher", "weak", r"blowfish|\bbf-cbc\b", "AES-256-GCM"),
    (
        "ecb",
        "ECB mode",
        "mode",
        "broken",
        r"\bECB\b|MODE_ECB|modes\.ECB|/ECB/|aes-\d+-ecb",
        "AES-GCM (authenticated) with a random 96-bit nonce",
    ),
    (
        "cbc",
        "CBC without MAC",
        "mode",
        "weak",
        r"MODE_CBC|modes\.CBC|/CBC/|aes-\d+-cbc",
        "AES-GCM or ChaCha20-Poly1305 (authenticated encryption)",
    ),
    (
        "aes128",
        "AES-128",
        "cipher",
        "weak",
        r"aes[-_]?128|AES128|key_size\s*=\s*16\b",
        "AES-256 (keeps a 128-bit margin against Grover)",
    ),
    (
        "aes256",
        "AES-256",
        "cipher",
        "ok",
        r"aes[-_]?256|AES256|AESGCM|aes-gcm|MODE_GCM|ChaCha20|chacha20",
        None,
    ),
    (
        "static_iv",
        "Static IV / nonce",
        "mode",
        "broken",
        r"\b(iv|nonce)\s*=\s*(b?['\"][^'\"]{6,}['\"]|bytes\(\s*\d+\s*\)|b?['\"]\\x00)|createCipheriv\([^)]*Buffer\.alloc\(\s*\d+\s*\)",
        "Random nonce per message (os.urandom(12)); never reuse with the same key",
    ),
    # asymmetric (quantum-vulnerable)
    (
        "rsa",
        "RSA",
        "asymmetric",
        "quantum",
        r"\brsa\b|RSA\.generate|generate_private_key\([^)]*rsa|KeyPairGenerator\.getInstance\(\s*\"RSA|crypto/rsa|RSA_generate_key|genrsa|ssh-rsa|PKCS1v15|RSA-OAEP|RSASSA",
        f"Key exchange: {PQ_KEM}. Signatures: {PQ_SIG}",
    ),
    (
        "rsa_small",
        "RSA < 2048 bits",
        "asymmetric",
        "broken",
        r"(rsa[^\n]{0,60}\b(512|768|1024)\b|\b(512|768|1024)\b[^\n]{0,30}rsa|key_size\s*=\s*(512|1024))",
        f"At least 3072-bit now; plan {PQ_SIG}",
    ),
    (
        "ecdsa",
        "ECDSA / ECC",
        "asymmetric",
        "quantum",
        r"ecdsa|\bsecp(256|384|521)[rk]1\b|prime256v1|\bP-(256|384|521)\b|elliptic\.P(256|384)|ec\.generate_private_key|crypto/ecdsa",
        PQ_SIG,
    ),
    (
        "ecdh",
        "ECDH / X25519 / DH",
        "key-exchange",
        "quantum",
        r"\becdh\b|x25519|curve25519|diffie.?hellman|\bDHE?\b|dh\.generate|crypto/ecdh|X448",
        PQ_KEM,
    ),
    ("ed25519", "Ed25519 / EdDSA", "signature", "quantum", r"ed25519|ed448|eddsa", PQ_SIG),
    (
        "dsa",
        "DSA",
        "signature",
        "broken",
        r"\bdsa\b(?!-)|KeyPairGenerator\.getInstance\(\s*\"DSA|crypto/dsa",
        PQ_SIG,
    ),
    (
        "pqc",
        "Post-quantum (ML-KEM / ML-DSA / SLH-DSA)",
        "pqc",
        "pqc",
        r"ml[-_]?kem|kyber|ml[-_]?dsa|dilithium|slh[-_]?dsa|sphincs|falcon|liboqs|oqs",
        None,
    ),
    # protocols
    (
        "tls_old",
        "TLS 1.0 / 1.1 / SSLv3",
        "protocol",
        "broken",
        r"TLSv1(\.0|_0)?\b(?![._]?[23])|TLSv1[._]1|SSLv[23]|PROTOCOL_TLSv1\b|PROTOCOL_SSLv|ssl_protocols[^;\n]*TLSv1(\s|;)|MinVersion:\s*tls\.VersionTLS1[01]",
        "TLS 1.3 (1.2 minimum) with hybrid post-quantum key exchange",
    ),
    (
        "noverify",
        "Certificate checks disabled",
        "protocol",
        "broken",
        r"verify\s*=\s*False|InsecureSkipVerify:\s*true|rejectUnauthorized:\s*false|CERT_NONE|check_hostname\s*=\s*False|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0",
        "Keep certificate and hostname verification on; pin a CA bundle if needed",
    ),
    # randomness and secrets
    (
        "weakrand",
        "Non-crypto RNG for secrets",
        "rng",
        "broken",
        r"(token|secret|password|salt|nonce|key|otp|session)[^\n]{0,40}(Math\.random\(|random\.(random|randint|choice)\(|rand\(\)|mt_rand)|(Math\.random\(|random\.(random|randint|choice)\(|mt_rand)[^\n]{0,60}(token|secret|password|salt|nonce|otp|session)",
        "secrets / os.urandom / crypto.getRandomValues / crypto/rand",
    ),
    (
        "hardkey",
        "Hard-coded key or secret",
        "secret",
        "broken",
        r"(secret_?key|private_?key|api_?key|aes_?key|encryption_?key|jwt_?secret)\s*[:=]\s*['\"][A-Za-z0-9+/=_\-]{12,}['\"]",
        "Load from a secrets manager or environment; rotate the exposed value",
    ),
    (
        "pem",
        "Private key committed",
        "secret",
        "broken",
        r"-----BEGIN (RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
        "Remove from the repo and history, rotate the key",
    ),
    (
        "jwt_none",
        "JWT alg none / HS256 shared secret",
        "token",
        "weak",
        r"alg(orithm)?['\"]?\s*[:=]\s*['\"](none|HS256)['\"]|algorithms\s*=\s*\[\s*['\"]HS256",
        "EdDSA/ES256 now, ML-DSA when your JWT library supports it; never 'none'",
    ),
]
COMPILED = [(i, a, p, r, re.compile(rx, R), fix) for i, a, p, r, rx, fix in RULES]

EXT = {
    ".py": "Python",
    ".js": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".jsx": "JavaScript",
    ".java": "Java",
    ".kt": "Kotlin",
    ".go": "Go",
    ".rs": "Rust",
    ".c": "C",
    ".h": "C",
    ".cc": "C++",
    ".cpp": "C++",
    ".hpp": "C++",
    ".cs": "C#",
    ".rb": "Ruby",
    ".php": "PHP",
    ".swift": "Swift",
    ".scala": "Scala",
    ".sh": "Shell",
    ".conf": "Config",
    ".cnf": "Config",
    ".yaml": "Config",
    ".yml": "Config",
    ".toml": "Config",
    ".ini": "Config",
    ".json": "Config",
    ".xml": "Config",
    ".properties": "Config",
    ".tf": "Terraform",
    ".pem": "Key",
    ".key": "Key",
    ".env": "Config",
    ".dockerfile": "Config",
    ".sql": "SQL",
}

DEPS = {  # dependency name -> (library, note)
    "pycryptodome": "PyCryptodome",
    "pycrypto": "PyCrypto (unmaintained, replace)",
    "cryptography": "pyca/cryptography",
    "rsa": "python-rsa",
    "node-forge": "node-forge",
    "crypto-js": "crypto-js (no AEAD, replace)",
    "jsonwebtoken": "jsonwebtoken",
    "bcrypt": "bcrypt",
    "jose": "jose",
    "bouncycastle": "Bouncy Castle",
    "bcprov": "Bouncy Castle",
    "liboqs": "liboqs (PQC)",
    "oqs": "liboqs (PQC)",
    "pyopenssl": "pyOpenSSL",
    "paramiko": "Paramiko (SSH)",
    "golang.org/x/crypto": "Go x/crypto",
    "ring": "ring (Rust)",
    "openssl": "OpenSSL",
    "libsodium": "libsodium",
    "tweetnacl": "TweetNaCl",
}
RISK_ORDER = {"broken": 0, "quantum": 1, "weak": 2, "ok": 3, "pqc": 4}
