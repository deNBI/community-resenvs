#!/usr/bin/env python3
"""Test an Ansible playbook repository locally with Molecule (same scenario as the CI workflow).

Interactive:      python3 run_molecule.py
Non-interactive:  python3 run_molecule.py --repo <url> --ref main --os 24.04
"""
import argparse
import os
import shutil
import sys
import tempfile
from pathlib import Path

from common import GREEN, RED, RESET, ask, check_prerequisites, choose, clone, fail, info, label, remote_branches, run

MOLECULE_DIR = Path(__file__).resolve().parent.parent / "molecule-check"
OS_VERSIONS = ["22.04", "24.04", "26.04"]
DEFAULT_OS = "24.04"
TRIVY_IMAGE = "aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36"
REQUIREMENTS = [MOLECULE_DIR / "requirements.txt", MOLECULE_DIR / "requirements.yml"]
VENV_DIR = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "resenv-molecule" / "venv"


def has_venv_support():
    return run([sys.executable, "-c", "import ensurepip, venv"], capture_output=True).returncode == 0


def ensure_venv_support():
    if has_venv_support():
        return
    hint = (f"  sudo apt install python3.{sys.version_info.minor}-venv" if shutil.which("apt-get")
            else f"  install the venv module for {sys.executable}")
    fail(f"Python venv support is missing. Install it and run the script again:\n{hint}")


def ensure_venv(reinstall):
    py = VENV_DIR / "bin" / "python"
    marker = VENV_DIR / ".installed"
    # Reinstall when the pinned versions change
    pins = "".join(f.read_text() for f in REQUIREMENTS)
    if reinstall and VENV_DIR.exists():
        shutil.rmtree(VENV_DIR)
    if marker.exists() and marker.read_text() == pins:
        return py
    ensure_venv_support()
    shutil.rmtree(VENV_DIR, ignore_errors=True)  # leftovers of an aborted setup
    info(f"Creating Python environment in {VENV_DIR}")
    VENV_DIR.parent.mkdir(parents=True, exist_ok=True)
    if run([sys.executable, "-m", "venv", str(VENV_DIR)]).returncode != 0:
        fail("Could not create the Python environment.")
    pip = [str(py), "-m", "pip", "install", "-q"]
    if run(pip + ["--upgrade", "pip"]).returncode or run(pip + ["-r", str(REQUIREMENTS[0])]).returncode:
        fail("Installing Molecule failed.")
    galaxy = VENV_DIR / "bin" / "ansible-galaxy"
    if run([str(galaxy), "collection", "install", "-p", str(VENV_DIR / "collections"),
             "-r", str(REQUIREMENTS[1])]).returncode:
        fail("Installing Ansible collections failed.")
    marker.write_text(pins)
    return py


def detect(py, target, playbook):
    res = run([str(py), str(MOLECULE_DIR / "detect_playbook.py"), str(target), playbook], capture_output=True, text=True)
    sys.stderr.write(res.stderr)
    if res.returncode != 0:
        fail("Could not determine the playbook (use --playbook).")
    return dict(line.split("=", 1) for line in res.stdout.splitlines() if "=" in line)


def trivy_scan(image, out):
    return run(["docker", "run", "--rm", "-v", "/var/run/docker.sock:/var/run/docker.sock",
                "-v", f"{out.parent}:/reports", TRIVY_IMAGE, "image", "--quiet", "--scanners", "vuln",
                "--format", "json", "--output", f"/reports/{out.name}", image]).returncode == 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", help="Git URL of the playbook repository")
    ap.add_argument("--ref", help="branch, tag or commit SHA")
    ap.add_argument("--os", choices=OS_VERSIONS, help="Ubuntu version of the test container")
    ap.add_argument("--playbook", default="", help="playbook path (default: auto-detect)")
    ap.add_argument("--extra-vars", default="location_url=test", help="passed to ansible-playbook -e")
    ap.add_argument("--check-url", default="http://localhost:3838/test/", help="URL that must answer 200 ('' = skip)")
    ap.add_argument("--severity", default="CRITICAL,HIGH", help="severities to report")
    scan_opt = ap.add_mutually_exclusive_group()
    scan_opt.add_argument("--scan", dest="scan", action="store_true", default=None,
                          help="run the trivy vulnerability scan (default)")
    scan_opt.add_argument("--no-scan", dest="scan", action="store_false", help="skip the vulnerability scan")
    ap.add_argument("--fail-on-vulns", action="store_true", help="exit 1 if the playbook introduces vulnerabilities")
    ap.add_argument("--keep-container", action="store_true", help="keep the container afterwards (molecule login)")
    venv_opt = ap.add_mutually_exclusive_group()
    venv_opt.add_argument("--keep-venv", dest="remove_venv", action="store_false", default=None,
                          help=f"keep the Python environment in {VENV_DIR} for later runs (default)")
    venv_opt.add_argument("--remove-venv", dest="remove_venv", action="store_true",
                          help="delete the Python environment after the run")
    ap.add_argument("--reinstall", action="store_true", help="recreate the Python environment")
    args = ap.parse_args()

    check_prerequisites()

    repo = args.repo or ask("Repository URL")
    if not repo:
        fail("No repository given.")
    ref = args.ref
    if ref is None:
        default, branches = remote_branches(repo)
        print("\nBranches (or type a tag / commit SHA):")
        ref = choose("Branch", branches, default, free_text=True) if branches else ask("Branch / SHA", default)
    os_version = args.os
    if os_version is None:
        print("\nUbuntu version:")
        os_version = choose("Ubuntu", OS_VERSIONS, DEFAULT_OS)
    scan = args.scan
    if scan is None:
        scan = args.repo is not None or not ask("\nRun vulnerability scan (trivy)? (Y/n)", "Y").lower().startswith("n")
    remove_venv = args.remove_venv
    if remove_venv is None:
        remove_venv = (args.repo is None
                       and ask("\nKeep the Python environment for later runs? (Y/n)", "Y").lower().startswith("n"))
    if remove_venv and args.keep_container:
        print("Note: keeping the Python environment, it is needed to remove the kept container.")
        remove_venv = False

    py = ensure_venv(args.reinstall)
    workdir = Path(tempfile.mkdtemp(prefix="resenv-molecule-"))
    target = workdir / "target"
    sha = clone(repo, ref, target)
    found = detect(py, target, args.playbook)
    reports = Path.cwd() / f"molecule-reports_{label(repo, ref, sha)}"
    reports.mkdir(exist_ok=True)

    env = {
        **os.environ,
        "PATH": f"{VENV_DIR / 'bin'}{os.pathsep}{os.environ['PATH']}",
        "ANSIBLE_COLLECTIONS_PATH": str(VENV_DIR / "collections"),
        "TARGET_PLAYBOOK": found["TARGET_PLAYBOOK"],
        "HOST_GROUP": found["HOST_GROUP"],
        "EXTRA_VARS": args.extra_vars,
        "CHECK_URL": args.check_url,
        "MOLECULE_IMAGE": f"ubuntu:{os_version}",
    }

    def molecule(step):
        info(f"molecule {step}")
        return run(["molecule", step], cwd=MOLECULE_DIR, env=env).returncode == 0

    results = {}
    try:
        if not molecule("create"):
            fail("Creating the test container failed.")
        if scan:
            run(["docker", "commit", "instance", "molecule-baseline:latest"], capture_output=True)
        results["Converge"] = molecule("converge")
        if results["Converge"]:
            results["Idempotence"] = molecule("idempotence")
            results["Verify"] = molecule("verify")
            if scan:
                info("Vulnerability scan (deployed vs. base image)")
                run(["docker", "commit", "instance", "molecule-deployed:latest"], capture_output=True)
                ok = all(trivy_scan(f"molecule-{n}:latest", reports / f"trivy-{n}.json")
                         for n in ("baseline", "deployed"))
                if ok:
                    diff = run([sys.executable, str(MOLECULE_DIR / "vuln_diff.py"),
                                str(reports / "trivy-baseline.json"), str(reports / "trivy-deployed.json"),
                                "--output", str(reports / "trivy-introduced.json"),
                                "--severity", args.severity, "--ignore-unfixed", "--fail"],
                               capture_output=True, text=True)
                    (reports / "trivy-summary.md").write_text(diff.stdout)
                    print(diff.stdout)
                    results["Vulnerabilities"] = diff.returncode == 0
                else:
                    results["Vulnerabilities"] = False
    finally:
        if args.keep_container:
            print(f"\nContainer kept. Inspect it with:\n  cd {MOLECULE_DIR} && PATH={VENV_DIR / 'bin'}:$PATH molecule login\n"
                  f"Remove it with:\n  cd {MOLECULE_DIR} && PATH={VENV_DIR / 'bin'}:$PATH molecule destroy")
        else:
            molecule("destroy")
        run(["docker", "rmi", "-f", "molecule-baseline:latest", "molecule-deployed:latest"], capture_output=True)
        shutil.rmtree(workdir, ignore_errors=True)
        if remove_venv:
            info(f"Removing Python environment {VENV_DIR}")
            shutil.rmtree(VENV_DIR, ignore_errors=True)

    print("\n" + "=" * 60)
    print(f"Repository : {repo}")
    print(f"Ref        : {ref or 'default branch'} ({sha[:7]})")
    print(f"Playbook   : {Path(found['TARGET_PLAYBOOK']).relative_to(target)}  (group {found['HOST_GROUP']})")
    print(f"Ubuntu     : {os_version}")
    for step, ok in results.items():
        warn_only = step == "Idempotence" or (step == "Vulnerabilities" and not args.fail_on_vulns)
        note = " (warning only)" if warn_only and not ok else ""
        status = f"{GREEN}OK{RESET}" if ok else f"{RED}FAILED{RESET}"
        print(f"{step:<16}: {status}{note}")
    print(f"Reports    : {reports}")
    print("=" * 60)

    warn_only = {"Idempotence"} | (set() if args.fail_on_vulns else {"Vulnerabilities"})
    blocking = [s for s, ok in results.items() if not ok and s not in warn_only]
    sys.exit(1 if blocking or not results.get("Converge") else 0)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        sys.exit("\nAborted.")
