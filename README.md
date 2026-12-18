<h1 align="center">Cipher<i>drift</i></h1>
<p align="center"><b>Every algorithm in your code, and how long it has left.</b><br>Crypto inventory, post-quantum readiness and a crypto-agility score for any codebase. CLI, web console, CycloneDX CBOM and SARIF for GitHub code scanning.</p>

![Cipherdrift report: agility score, risk mix and quantum clock](docs/hero.webp)

## Why

Encryption is usually chosen once and hard-coded everywhere. When an algorithm falls (MD5, SHA-1, RC4) or a whole family is scheduled to go (RSA and elliptic curves against quantum computers: NIST IR 8547 deprecates them from 2030 and disallows them from 2035), teams discover they cannot find all the places it is used. Cipherdrift is the inventory and the plan that make the swap a routine upgrade.

## What it finds

| Class | Examples |
|---|---|
| **Broken now** | MD5, SHA-1, DES/3DES, RC4, ECB, static IVs, RSA under 2048 bits, DSA, TLS 1.0/1.1/SSLv3, disabled certificate checks, `Math.random()` for tokens, hard-coded keys, committed private keys |
| **Quantum-vulnerable** | RSA, ECDSA, ECDH, X25519, Diffie-Hellman, Ed25519 |
| **Weak** | AES-128, CBC without a MAC, low-iteration PBKDF2, Blowfish, JWT HS256 / `alg: none` |
| **Modern / post-quantum** | AES-256-GCM, ChaCha20, SHA-2/3, BLAKE, Argon2, bcrypt, ML-KEM, ML-DSA, SLH-DSA, liboqs |

Python, JavaScript/TypeScript, Java/Kotlin, Go, Rust, C/C++, C#, Ruby, PHP, Swift, shell, nginx/OpenSSL/YAML/TOML configs, Terraform, plus crypto libraries in `requirements.txt`, `package.json`, `go.mod`, `Cargo.toml`, `pom.xml`. Comments, docstrings and tests are listed but not scored.

![Findings grouped by file with the replacement for each](docs/findings.webp)

## Output

- **Agility score (0–100):** how fast you could swap algorithms. It drops for broken and quantum-vulnerable crypto, for the same algorithm hard-coded across many files, and for risky crypto outside a central config or crypto module.
- **Migration plan:** one row per algorithm with uses, files, effort (S/M/L), the replacement (for example ML-KEM-768 hybrid with X25519, ML-DSA-65, AES-256-GCM, Argon2id) and a deadline.
- **CBOM:** CycloneDX 1.6 cryptographic bill of materials with every occurrence.
- **SARIF 2.1.0:** upload to GitHub code scanning and see findings inline in pull requests.

## Use

```sh
pip install -r requirements.txt
python run.py                                   # web console: http://127.0.0.1:8111
python cli.py scan ./my-service --cbom cbom.json --sarif cipherdrift.sarif --fail-on broken
python cli.py scan https://github.com/org/repo  # public repos are shallow-cloned to a temp dir
```

Or install the CLI: `pip install git+https://github.com/kozimateo/cipherdrift`, then `cipherdrift scan .`

In CI, copy [`docs/github-action.yml`](docs/github-action.yml): it fails the build on broken crypto and uploads SARIF.

## Limits

Cipherdrift reads source, not binaries or running traffic. Pattern matching finds the call sites that matter but can miss crypto chosen at runtime from data, and can flag a word in an unusual context. Treat each finding as a lead and confirm it in the code.

[AGPL-3.0](LICENSE)
