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


def counts(vulns, severities):
    c = Counter(v.get("Severity", "UNKNOWN") for v in vulns)
    return [str(c.get(s, 0)) for s in severities]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("baseline")
    ap.add_argument("deployed")
    ap.add_argument("--output", required=True, help="JSON file for introduced vulnerabilities")
    ap.add_argument("--severity", default="CRITICAL,HIGH", help="comma-separated severities to report")
    ap.add_argument("--fail", action="store_true", help="exit 1 if any reported vulnerability was introduced")
    ap.add_argument("--ignore-unfixed", action="store_true", help="skip vulnerabilities without a fix")
    args = ap.parse_args()
    sev = [s for s in SEVERITIES if s in {x.strip().upper() for x in args.severity.split(",")}]

    base, deployed = load(args.baseline), load(args.deployed)
    base = {k: v for k, v in base.items() if v.get("Severity") in sev}
    deployed = {k: v for k, v in deployed.items() if v.get("Severity") in sev}
    new = [v for k, v in deployed.items() if k not in base]
    unfixed = [v for v in new if not v.get("FixedVersion")]
    if args.ignore_unfixed:
        new = [v for v in new if v.get("FixedVersion")]
    new.sort(key=lambda v: (SEVERITIES.index(v.get("Severity", "UNKNOWN")), v["PkgName"]))
    with open(args.output, "w") as f:
        json.dump(new, f, indent=2)

    print("| | " + " | ".join(sev) + " |")
    print("|---|" + "---|" * len(sev))
    print("| Base image | " + " | ".join(counts(base.values(), sev)) + " |")
    print("| Deployed | " + " | ".join(counts(deployed.values(), sev)) + " |")
    print("| **Introduced by playbook** | " + " | ".join(f"**{n}**" for n in counts(new, sev)) + " |")
    if args.ignore_unfixed and unfixed:
        print("| Introduced, no fix (hidden) | " + " | ".join(counts(unfixed, sev)) + " |")
        pkgs = Counter(v["PkgName"] for v in unfixed).most_common()
        listed = ", ".join(f"{p} ({n})" for p, n in pkgs[:10])
        if len(pkgs) > 10:
            listed += f", …{len(pkgs) - 10} more"
        print(f"\nHidden (no fix): {listed}. Full data in `trivy-deployed.json`.")

    shown = new
    if shown:
        print(f"\n#### Introduced vulnerabilities ({', '.join(sev)})\n")
        print("| Severity | Package | Installed | Fixed | ID | Type |")
        print("|---|---|---|---|---|---|")
        for v in shown[:50]:
            print(f"| {v['Severity']} | {v['PkgName']} | {v.get('InstalledVersion', '')} "
                  f"| {v.get('FixedVersion', '') or '–'} | {v['VulnerabilityID']} | {v['Type']} |")
        if len(shown) > 50:
            print(f"\n…and {len(shown) - 50} more, see artifact.")

    if args.fail and new:
        sys.exit(1)


if __name__ == "__main__":
    main()
