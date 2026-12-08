#!/usr/bin/env python3
"""List MegaLinter SARIF findings with rule, location and description.

Usage: sarif_findings.py <megalinter-report.sarif> [--text] [--limit N]
"""
import argparse
import json
import re
import sys
from pathlib import Path


def findings(sarif):
    for run in sarif.get("runs", []):
        driver = run.get("tool", {}).get("driver", {})
        linter = re.sub(r"\s*\(MegaLinter.*\)$", "", driver.get("name", "?"))
        rules = {r.get("id"): r for r in driver.get("rules", [])}
        for res in run.get("results", []):
            rule_id = res.get("ruleId", "?")
            rule = rules.get(rule_id, {})
            loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
            line = loc.get("region", {}).get("startLine")
            path = loc.get("artifactLocation", {}).get("uri", "?")
            desc = (rule.get("shortDescription") or rule.get("help") or {}).get("text", "")
            yield {
                "linter": linter,
                "level": res.get("level", rule.get("defaultConfiguration", {}).get("level", "?")),
                "rule": rule_id,
                "url": rule.get("helpUri", ""),
                "location": f"{path}:{line}" if line else path,
                "description": desc.strip(),
                "message": res.get("message", {}).get("text", "").strip(),
            }


def md(text):
    return text.replace("|", "\\|").replace("\n", " ")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("sarif", type=Path)
    ap.add_argument("--text", action="store_true", help="plain text instead of Markdown")
    ap.add_argument("--limit", type=int, default=100)
    args = ap.parse_args()
    if not args.sarif.is_file():
        return
    items = list(findings(json.loads(args.sarif.read_text())))
    if not items:
        return
    shown = items[: args.limit]
    if args.text:
        print(f"Findings ({len(items)}):")
        for f in shown:
            print(f"  [{f['level']}] {f['linter']} {f['rule']}  {f['location']}")
            print(f"      {f['message']}" + (f" - {f['description']}" if f["description"] else ""))
            if f["url"]:
                print(f"      {f['url']}")
    else:
        print(f"### Findings ({len(items)})\n")
        print("| Level | Linter | Rule | Location | Message |")
        print("|---|---|---|---|---|")
        for f in shown:
            rule = f"[`{f['rule']}`]({f['url']})" if f["url"] else f"`{f['rule']}`"
            msg = md(f["message"] + (f"<br>{f['description']}" if f["description"] else ""))
            print(f"| {f['level']} | {md(f['linter'])} | {rule} | `{md(f['location'])}` | {msg} |")
    if len(items) > len(shown):
        print(f"\n... {len(items) - len(shown)} more, see the SARIF report.")


if __name__ == "__main__":
    sys.exit(main())
