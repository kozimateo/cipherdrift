"""Walk a codebase, inventory every cryptographic use, score crypto-agility and export CBOM / SARIF."""

import hashlib
import os
import re
import subprocess
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

from .rules import COMPILED, DEPS, EXT, RISK_ORDER

SKIP_DIRS = {
    ".git",
    "node_modules",
    "vendor",
    "dist",
    "build",
    ".venv",
    "venv",
    "__pycache__",
    ".tox",
    "target",
    ".next",
    "coverage",
    ".idea",
}
MAX_BYTES = 1_500_000
CONFIG_HINT = re.compile(r"(config|settings|crypto|security|const)", re.I)


def clone(url, log=print):
    """Shallow-clone a public Git repository into a temporary folder and return its path."""
    if not re.match(
        r"^https://(github\.com|gitlab\.com|bitbucket\.org|codeberg\.org)/[\w.\-]+/[\w.\-]+(\.git)?/?$",
        url,
    ):
        raise ValueError(
            "Only public https GitHub, GitLab, Bitbucket or Codeberg repository URLs are accepted."
        )
    d = tempfile.mkdtemp(prefix="cipherdrift-")
    log(f"cloning {url}")
    subprocess.run(
        ["git", "clone", "--depth", "1", "--quiet", url, d],
        check=True,
        timeout=180,
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0"},
    )
    return d


def files(root):
    """Yield source files under ``root``, skipping vendored and build folders."""
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in SKIP_DIRS]
        for f in fns:
            p = Path(dp, f)
            ext = (
                p.suffix.lower()
                if p.suffix
                else ("." + f.lower() if f.lower() in ("dockerfile", ".env") else "")
            )
            if ext in EXT or f in (
                "requirements.txt",
                "package.json",
                "go.mod",
                "Cargo.toml",
                "pom.xml",
                "build.gradle",
                "Gemfile",
                "composer.json",
            ):
                try:
                    if p.stat().st_size <= MAX_BYTES:
                        yield p
                except OSError:
                    pass


def deps(root):
    """Return cryptography libraries declared in the project's dependency manifests."""
    found = []
    for p in files(root):
        if p.name not in (
            "requirements.txt",
            "package.json",
            "go.mod",
            "Cargo.toml",
            "pom.xml",
            "build.gradle",
            "Gemfile",
            "composer.json",
        ):
            continue
        t = p.read_text(errors="ignore").lower()
        for k, v in DEPS.items():
            if re.search(r"(^|[\s\"'/:=<>])" + re.escape(k) + r"([\s\"'@=<>~^,:]|$)", t, re.M):
                found.append({"library": v, "manifest": str(p.relative_to(root))})
    return found


def scan(root, log=print):
    """Scan a folder and return every cryptographic finding with its risk level."""
    root = Path(root)
    out = []
    nfiles = 0
    langs = Counter()
    for p in files(root):
        rel = str(p.relative_to(root))
        nfiles += 1
        lang = EXT.get(p.suffix.lower(), "Manifest")
        langs[lang] += 1
        try:
            text = p.read_text(errors="ignore")
        except OSError:
            continue
        test = bool(
            re.search(
                r"(^|/)(tests?|spec|__tests__|fixtures?|examples?)/|_test\.|\.test\.|\.spec\.",
                rel,
                re.I,
            )
        )
        in_doc = False
        for n, line in enumerate(text.splitlines(), 1):
            st = line.strip()
            q = st.count('"""') + st.count("'''")
            comment = in_doc or st.startswith(
                ("#", "//", "*", "/*", "--", ";", '"""', "'''", "<!--")
            )
            if q % 2 == 1:
                in_doc = not in_doc
            if len(line) > 600:
                continue
            for rid, alg, prim, risk, rx, fix in COMPILED:
                m = rx.search(line)
                if not m:
                    continue
                if rid == "rsa" and re.search(r"(rsa[^\n]{0,60}\b(512|768|1024)\b)", line, re.I):
                    continue
                if (
                    rid == "sha1"
                    and re.search(r"git|commit|etag|checksum", line, re.I)
                    and risk == "broken"
                ):
                    risk_eff = "weak"
                else:
                    risk_eff = risk
                out.append(
                    {
                        "rule": rid,
                        "algorithm": alg,
                        "primitive": prim,
                        "risk": risk_eff,
                        "file": rel,
                        "line": n,
                        "col": m.start() + 1,
                        "language": lang,
                        "snippet": line.strip()[:220],
                        "fix": fix,
                        "test_code": test or comment,
                        "comment": comment,
                        "inline": not CONFIG_HINT.search(rel),
                    }
                )
    log(f"{nfiles} files, {len(out)} crypto uses")
    return out, nfiles, langs


def agility(findings):
    """0-100: how fast this codebase could swap algorithms. Penalises broken/quantum use, scattered call sites, no PQC."""
    prod = [f for f in findings if not f["test_code"]]
    if not prod:
        return 100, {}
    c = Counter(f["risk"] for f in prod)
    sites = defaultdict(set)
    for f in prod:
        sites[f["rule"]].add(f["file"])
    scatter = sum(
        max(0, len(v) - 1)
        for k, v in sites.items()
        if k not in ("sha2", "aes256", "bcrypt", "argon2", "blake", "sha3", "scrypt")
    )
    inline = sum(1 for f in prod if f["inline"] and f["risk"] in ("broken", "quantum", "weak"))
    score = (
        100
        - min(40, c["broken"] * 6)
        - min(25, c["quantum"] * 2.5)
        - min(10, c["weak"] * 1.5)
        - min(15, scatter * 1.5)
        - min(10, inline * 0.5)
    )
    if c["pqc"]:
        score += 8
    parts = {
        "broken": c["broken"],
        "quantum": c["quantum"],
        "weak": c["weak"],
        "ok": c["ok"],
        "pqc": c["pqc"],
        "scattered_sites": scatter,
        "inline_risky": inline,
    }
    return max(0, min(100, round(score))), parts


def plan(findings):
    """One migration item per algorithm, ordered by risk then reach."""
    by = defaultdict(list)
    for f in findings:
        if f["risk"] in ("broken", "quantum", "weak") and not f["test_code"]:
            by[(f["rule"], f["algorithm"], f["risk"], f["fix"])].append(f)
    items = []
    for (rid, alg, risk, fix), fs in by.items():
        items.append(
            {
                "rule": rid,
                "algorithm": alg,
                "risk": risk,
                "replace_with": fix,
                "uses": len(fs),
                "files": sorted({x["file"] for x in fs})[:20],
                "effort": "S"
                if len({x["file"] for x in fs}) <= 2
                else "M"
                if len({x["file"] for x in fs}) <= 8
                else "L",
                "deadline": "now"
                if risk == "broken"
                else "before 2030 (NIST IR 8547 deprecates RSA/ECC by 2030, disallows by 2035)"
                if risk == "quantum"
                else "next refactor",
            }
        )
    items.sort(key=lambda i: (RISK_ORDER[i["risk"]], -i["uses"]))
    return items


def cbom(name, findings):
    """CycloneDX 1.6 cryptographic bill of materials (one component per algorithm)."""
    comps = {}
    for f in findings:
        k = f["algorithm"]
        c = comps.setdefault(
            k,
            {
                "type": "cryptographic-asset",
                "bom-ref": "crypto/" + f["rule"],
                "name": k,
                "cryptoProperties": {
                    "assetType": "protocol"
                    if f["primitive"] == "protocol"
                    else "related-crypto-material"
                    if f["primitive"] == "secret"
                    else "algorithm",
                    "algorithmProperties": {
                        "primitive": f["primitive"],
                        "nistQuantumSecurityLevel": 0 if f["risk"] in ("quantum", "broken") else 1,
                    },
                },
                "properties": [{"name": "cipherdrift:risk", "value": f["risk"]}],
                "evidence": {"occurrences": []},
            },
        )
        if len(c["evidence"]["occurrences"]) < 50:
            c["evidence"]["occurrences"].append({"location": f["file"], "line": f["line"]})
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "tools": {
                "components": [{"type": "application", "name": "cipherdrift", "version": "1.0.0"}]
            },
            "component": {"type": "application", "name": name},
        },
        "components": list(comps.values()),
    }


def sarif(findings):
    """Convert findings to a SARIF 2.1.0 report for code scanning."""
    rules = {}
    results = []
    lvl = {"broken": "error", "quantum": "warning", "weak": "warning"}
    for f in findings:
        if f["risk"] not in lvl:
            continue
        rules.setdefault(
            f["rule"],
            {
                "id": f["rule"],
                "name": f["algorithm"],
                "shortDescription": {"text": f"{f['algorithm']} ({f['risk']})"},
                "help": {"text": f"Replace with: {f['fix']}"},
            },
        )
        results.append(
            {
                "ruleId": f["rule"],
                "level": lvl[f["risk"]],
                "message": {"text": f"{f['algorithm']}: {f['risk']}. Replace with {f['fix']}."},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f["file"]},
                            "region": {"startLine": f["line"], "startColumn": f["col"]},
                        }
                    }
                ],
                "partialFingerprints": {
                    "cd/v1": hashlib.sha256(
                        f"{f['rule']}|{f['file']}|{f['snippet']}".encode()
                    ).hexdigest()[:32]
                },
            }
        )
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Cipherdrift",
                        "informationUri": "https://github.com/kozimateo/cipherdrift",
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def run(target, log=print):
    """Scan a path or repository URL and build the full report (findings, plan, CBOM, SARIF)."""
    tmp = None
    if str(target).startswith("https://"):
        tmp = target_dir = clone(target, log)
    else:
        target_dir = target
    if not Path(target_dir).is_dir():
        raise ValueError("Path not found.")
    f, n, langs = scan(target_dir, log)
    score, parts = agility(f)
    name = str(target).rstrip("/").split("/")[-1].removesuffix(".git")
    res = {
        "target": str(target),
        "name": name,
        "files": n,
        "languages": dict(langs.most_common()),
        "findings": f,
        "score": score,
        "parts": parts,
        "plan": plan(f),
        "deps": deps(target_dir),
        "counts": dict(Counter(x["risk"] for x in f)),
    }
    res["cbom"] = cbom(name, f)
    res["sarif"] = sarif(f)
    if tmp:
        import shutil

        shutil.rmtree(tmp, ignore_errors=True)
    return res
