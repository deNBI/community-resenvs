"""Compare two trivy JSON reports; report only vulnerabilities the playbook introduced."""
import argparse
import json
import sys
from collections import Counter

SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]


def load(path):
    vulns = {}
    with open(path) as f:
        report = json.load(f)
    for result in report.get("Results") or []:
        for v in result.get("Vulnerabilities") or []:
            key = (v["PkgName"], v.get("InstalledVersion", ""), v["VulnerabilityID"])
            vulns[key] = {**v, "Type": result.get("Type", ""), "Target": result.get("Target", "")}
    return vulns


def counts(vulns):
    c = Counter(v.get("Severity", "UNKNOWN") for v in vulns)
    return [str(c.get(s, 0)) for s in SEVERITIES]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("baseline")
    ap.add_argument("deployed")
    ap.add_argument("--output", required=True, help="JSON file for introduced vulnerabilities")
    ap.add_argument("--fail-on", default="", help="comma-separated severities that fail the check")
    ap.add_argument("--ignore-unfixed", action="store_true", help="skip vulnerabilities without a fix")
    args = ap.parse_args()

    base, deployed = load(args.baseline), load(args.deployed)
    new = [v for k, v in deployed.items() if k not in base]
    unfixed = [v for v in new if not v.get("FixedVersion")]
    if args.ignore_unfixed:
        new = [v for v in new if v.get("FixedVersion")]
    new.sort(key=lambda v: (SEVERITIES.index(v.get("Severity", "UNKNOWN")), v["PkgName"]))
    with open(args.output, "w") as f:
        json.dump(new, f, indent=2)

    print("| | " + " | ".join(SEVERITIES) + " |")
    print("|---|" + "---|" * len(SEVERITIES))
    print("| Base image | " + " | ".join(counts(base.values())) + " |")
    print("| Deployed | " + " | ".join(counts(deployed.values())) + " |")
    print("| **Introduced by playbook** | " + " | ".join(f"**{n}**" for n in counts(new)) + " |")
    if args.ignore_unfixed and unfixed:
        print(f"\n{len(unfixed)} introduced vulnerabilities without an available fix are not counted "
              "(see `trivy-deployed.json`).")

    shown = [v for v in new if v.get("Severity") in ("CRITICAL", "HIGH")]
    if shown:
        print("\n#### Introduced HIGH/CRITICAL\n")
        print("| Severity | Package | Installed | Fixed | ID | Type |")
        print("|---|---|---|---|---|---|")
        for v in shown[:50]:
            print(f"| {v['Severity']} | {v['PkgName']} | {v.get('InstalledVersion', '')} "
                  f"| {v.get('FixedVersion', '') or '–'} | {v['VulnerabilityID']} | {v['Type']} |")
        if len(shown) > 50:
            print(f"\n…and {len(shown) - 50} more, see artifact.")

    fail_on = {s.strip().upper() for s in args.fail_on.split(",") if s.strip()}
    if any(v.get("Severity") in fail_on for v in new):
        sys.exit(1)


if __name__ == "__main__":
    main()
