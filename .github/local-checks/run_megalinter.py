#!/usr/bin/env python3
"""Scan a playbook repository locally with MegaLinter (same image and config as the CI workflow).

Interactive:      python3 run_megalinter.py
Repository:       python3 run_megalinter.py --repo <url> --ref main
Local directory:  python3 run_megalinter.py --path .     (includes uncommitted changes)
"""
import argparse
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

from common import ask, check_prerequisites, choose, clone, fail, info, label, remote_branches, run

IMAGE = "ghcr.io/oxsecurity/megalinter-security:v10.2.0@sha256:5e2a790018a560430fcc36ab367f87a99f8e9f9a1f0af968aa9bb6db944fdf1f"
ANSIBLE_LINT_DEFAULT = Path(__file__).resolve().parent.parent / "megalinter" / "ansible-lint.yml"
FINDINGS_SCRIPT = ANSIBLE_LINT_DEFAULT.parent / "sarif_findings.py"
ANSIBLE_LINT_CONFIGS = [".ansible-lint", ".ansible-lint.yml", ".ansible-lint.yaml",
                        ".config/ansible-lint.yml", ".config/ansible-lint.yaml"]


def local_label(path):
    sha = run(["git", "-C", str(path), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    dirty = run(["git", "-C", str(path), "status", "--porcelain"], capture_output=True, text=True).stdout.strip()
    raw = f"{path.name}_local" + (f"_{sha[:7]}" if sha else "") + ("-dirty" if dirty else "")
    return re.sub(r"[^A-Za-z0-9._-]+", "-", raw)


def summary_table(log):
    lines = log.read_text(errors="replace").splitlines()
    start = next((i for i, line in enumerate(lines) if "SUMMARY" in line and line.startswith("+")), None)
    if start is None:
        return ""
    table = []
    for line in lines[start:]:
        if not line.strip():
            break
        table.append(line)
    return "\n".join(table)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group()
    src.add_argument("--repo", help="Git URL of the repository")
    src.add_argument("--path", help="local directory to scan (uncommitted changes included)")
    ap.add_argument("--ref", help="branch, tag or commit SHA (only with --repo)")
    args = ap.parse_args()

    check_prerequisites()

    repo, path, ref = args.repo, args.path, args.ref
    if not repo and not path:
        answer = ask("Repository URL or local directory", ".")
        if Path(answer).expanduser().is_dir():
            path = answer
        else:
            repo = answer
    if repo and ref is None:
        default, branches = remote_branches(repo)
        print("\nBranches (or type a tag / commit SHA):")
        ref = choose("Branch", branches, default, free_text=True) if branches else ask("Branch / SHA", default)

    if run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode != 0:
        info("Downloading the MegaLinter image (several GB, only the first time)")
        if run(["docker", "pull", IMAGE]).returncode != 0:
            fail(f"Could not download {IMAGE}.")

    workdir = Path(tempfile.mkdtemp(prefix="resenv-megalinter-"))
    target = workdir / "target"
    try:
        if repo:
            sha = clone(repo, ref, target)
            name = label(repo, ref, sha)
        else:
            source = Path(path).expanduser().resolve()
            info(f"Copying {source}")
            shutil.copytree(source, target, symlinks=True, ignore=shutil.ignore_patterns(".git"))
            name = local_label(source)

        if not any((target / c).is_file() for c in ANSIBLE_LINT_CONFIGS):
            shutil.copy(ANSIBLE_LINT_DEFAULT, target / ".ansible-lint")

        reports = Path.cwd() / f"megalinter-reports_{name}"
        shutil.rmtree(reports, ignore_errors=True)
        reports.mkdir()
        log = reports / "megalinter-console.log"

        info("Running MegaLinter (takes a few minutes)")
        with open(log, "w") as out:
            rc = run(["docker", "run", "--rm",
                      "-v", f"{target}:/tmp/lint:ro", "-v", f"{reports}:/reports",
                      "-e", "REPORT_OUTPUT_FOLDER=/reports", "-e", "MARKDOWN_SUMMARY_REPORTER=true",
                      "-e", "SARIF_REPORTER=true", "-e", "FLAVOR_SUGGESTIONS=false",
                      "-e", r"FILTER_REGEX_EXCLUDE=(\.git/)", IMAGE],
                     stdout=out, stderr=out).returncode
        # Reports are written as root inside the container
        run(["docker", "run", "--rm", "-v", f"{reports}:/reports", "--entrypoint", "chown", IMAGE,
             "-R", f"{os.getuid()}:{os.getgid()}", "/reports"], capture_output=True)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)

    print()
    print(summary_table(log) or f"No summary found, see {log}")
    print()
    run([sys.executable, str(FINDINGS_SCRIPT), str(reports / "megalinter-report.sarif"), "--text"])
    print("\n" + "=" * 60)
    print(f"Source  : {repo or Path(path).expanduser().resolve()}")
    if repo:
        print(f"Ref     : {ref or 'default branch'} ({sha[:7]})")
    print(f"Result  : {'OK' if rc == 0 else 'errors found'}")
    print(f"Reports : {reports}")
    print(f"          details per linter in {reports / 'linters_logs'}")
    print("=" * 60)
    sys.exit(0 if rc == 0 else 1)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("\nAborted.")
