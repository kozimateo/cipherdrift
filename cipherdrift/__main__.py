"""Cipherdrift CLI.

python cli.py scan ./my-repo --cbom cbom.json --sarif cipherdrift.sarif --fail-on broken
python cli.py scan https://github.com/org/repo
"""

import argparse
import json
import sys

from cipherdrift import scan

ICON = {"broken": "✖", "quantum": "◆", "weak": "▲", "ok": "·", "pqc": "✓"}


def _write_json(path, data, **kwargs):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(data, fh, **kwargs)


def main():
    """Command-line entry point."""
    p = argparse.ArgumentParser(
        prog="cipherdrift", description="Crypto inventory, post-quantum readiness and agility score"
    )
    sp = p.add_subparsers(dest="cmd", required=True)
    s = sp.add_parser("scan")
    s.add_argument("target", help="directory or public git URL")
    s.add_argument("--cbom")
    s.add_argument("--sarif")
    s.add_argument("--json")
    s.add_argument(
        "--fail-on",
        choices=["broken", "quantum", "weak"],
        help="exit 1 if production code has findings at this level or worse",
    )
    a = p.parse_args()
    r = scan.run(a.target, log=lambda m: print(m, file=sys.stderr))
    print(f"\nCipherdrift · {r['name']} · agility {r['score']}/100 · {r['files']} files")
    for k in ("broken", "quantum", "weak", "ok", "pqc"):
        if r["counts"].get(k):
            print(f"  {ICON[k]} {k:<8} {r['counts'][k]}")
    print("\nMigration plan")
    for i in r["plan"]:
        print(
            f"  [{i['risk']:<7}] {i['algorithm']:<32} {i['uses']:>3} uses  effort {i['effort']}  → {i['replace_with']}"
        )
    for flag, key in ((a.cbom, "cbom"), (a.sarif, "sarif")):
        if flag:
            _write_json(flag, r[key], indent=1)
            print("wrote", flag)
    if a.json:
        summary = {k: v for k, v in r.items() if k not in ("cbom", "sarif")}
        _write_json(a.json, summary, indent=1)
    if a.fail_on:
        order = ["broken", "quantum", "weak"][: ["broken", "quantum", "weak"].index(a.fail_on) + 1]
        if any(f["risk"] in order and not f["test_code"] for f in r["findings"]):
            sys.exit(1)


if __name__ == "__main__":
    main()
