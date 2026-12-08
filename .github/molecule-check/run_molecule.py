#!/usr/bin/env python3
"""Test an Ansible playbook repository locally with Molecule (same scenario as the CI workflow).

Interactive:      python3 run_molecule.py
Non-interactive:  python3 run_molecule.py --repo <url> --ref main --os 24.04
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
GREEN, RED, RESET = "\033[32m", "\033[31m", "\033[0m"
OS_VERSIONS = ["22.04", "24.04", "26.04"]
DEFAULT_OS = "24.04"
TRIVY_IMAGE = "aquasec/trivy:0.72.0"
PACKAGES = ["molecule", "molecule-plugins[docker]", "ansible-core", "docker"]
COLLECTIONS = ["community.docker", "ansible.posix"]
VENV_DIR = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "resenv-molecule" / "venv"


def info(msg):
    print(f"\n\033[1;34m==> {msg}\033[0m", flush=True)


def fail(msg):
    sys.exit(f"\033[1;31mError:\033[0m {msg}")


def run(cmd, **kw):
    return subprocess.run(cmd, **kw)


def ask(prompt, default=""):
    suffix = f" [{default}]" if default else ""
    try:
        answer = input(f"{prompt}{suffix}: ").strip()
    except EOFError:
        answer = ""
    return answer or default


def choose(prompt, options, default, free_text=False):
    for i, opt in enumerate(options, 1):
        print(f"  {i}) {opt}{'  (default)' if opt == default else ''}")
    while True:
        answer = ask(prompt, default)
        if answer.isdigit() and 1 <= int(answer) <= len(options):
            return options[int(answer) - 1]
        if answer in options or (free_text and answer):
            return answer
        print("  Please enter a number from the list.")


def check_prerequisites():
    apt = shutil.which("apt-get") is not None
    if not shutil.which("git"):
        fail("Git is not installed." + ("\n  sudo apt install git" if apt else ""))
    if not shutil.which("docker"):
        fail("Docker is not installed. Install it and run the script again:\n"
             + ("  sudo apt install docker.io\n  sudo usermod -aG docker $USER   # then log out and in again\n"
                if apt else "")
             + "  or see https://docs.docker.com/engine/install/")
    res = run(["docker", "info"], capture_output=True, text=True)
    if res.returncode != 0:
        if "permission denied" in res.stderr.lower():
            fail("Your user may not use Docker:\n  sudo usermod -aG docker $USER   # then log out and in again")
        fail("Docker is installed but not running:\n  sudo systemctl start docker")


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
    if reinstall and VENV_DIR.exists():
        shutil.rmtree(VENV_DIR)
    if marker.exists():
        return py
    ensure_venv_support()
    shutil.rmtree(VENV_DIR, ignore_errors=True)  # leftovers of an aborted setup
    info(f"Creating Python environment in {VENV_DIR}")
    VENV_DIR.parent.mkdir(parents=True, exist_ok=True)
    if run([sys.executable, "-m", "venv", str(VENV_DIR)]).returncode != 0:
        fail("Could not create the Python environment.")
    pip = [str(py), "-m", "pip", "install", "-q"]
    if run(pip + ["--upgrade", "pip"]).returncode or run(pip + PACKAGES).returncode:
        fail("Installing Molecule failed.")
    galaxy = VENV_DIR / "bin" / "ansible-galaxy"
    if run([str(galaxy), "collection", "install", "-p", str(VENV_DIR / "collections"), *COLLECTIONS]).returncode:
        fail("Installing Ansible collections failed.")
    marker.touch()
    return py


def remote_branches(repo):
    res = run(["git", "ls-remote", "--symref", repo, "HEAD"], capture_output=True, text=True)
    if res.returncode != 0:
        fail(f"Cannot reach repository '{repo}':\n{res.stderr.strip()}")
    m = re.search(r"ref: refs/heads/(\S+)\s+HEAD", res.stdout)
    default = m.group(1) if m else ""
    res = run(["git", "ls-remote", "--heads", repo], capture_output=True, text=True)
    branches = [line.split("refs/heads/", 1)[1] for line in res.stdout.splitlines() if "refs/heads/" in line]
    return default, sorted(branches, key=lambda b: (b != default, b))


def clone(repo, ref, dest):
    info(f"Cloning {repo} ({ref or 'default branch'})")
    if run(["git", "clone", "-q", repo, str(dest)]).returncode:
        fail("git clone failed.")
    if ref:
        ok = run(["git", "-C", str(dest), "checkout", "-q", ref], capture_output=True).returncode == 0
        if not ok:
            ok = (run(["git", "-C", str(dest), "fetch", "-q", "origin", ref]).returncode == 0
                  and run(["git", "-C", str(dest), "checkout", "-q", "FETCH_HEAD"]).returncode == 0)
        if not ok:
            fail(f"Ref '{ref}' not found.")
    return run(["git", "-C", str(dest), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()


def detect(py, target, playbook):
    res = run([str(py), str(HERE / "detect_playbook.py"), str(target), playbook], capture_output=True, text=True)
    sys.stderr.write(res.stderr)
    if res.returncode != 0:
        fail("Could not determine the playbook (use --playbook).")
    return dict(line.split("=", 1) for line in res.stdout.splitlines() if "=" in line)


def trivy_scan(image, out):
    return run(["docker", "run", "--rm", "-v", "/var/run/docker.sock:/var/run/docker.sock",
                "-v", f"{out.parent}:/reports", TRIVY_IMAGE, "image", "--quiet", "--scanners", "vuln",
                "--format", "json", "--output", f"/reports/{out.name}", image]).returncode == 0


def label(repo, ref, sha):
    name = "_".join(re.sub(r"\.git$", "", repo.rstrip("/")).replace(":", "/").split("/")[-2:])
    raw = f"{name}_{sha[:7]}" if sha.startswith(ref or "\0") else f"{name}_{ref or 'default'}_{sha[:7]}"
    return re.sub(r"[^A-Za-z0-9._-]+", "-", raw)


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
        return run(["molecule", step], cwd=HERE, env=env).returncode == 0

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
                    diff = run([sys.executable, str(HERE / "vuln_diff.py"),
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
            print(f"\nContainer kept. Inspect it with:\n  cd {HERE} && PATH={VENV_DIR / 'bin'}:$PATH molecule login\n"
                  f"Remove it with:\n  cd {HERE} && PATH={VENV_DIR / 'bin'}:$PATH molecule destroy")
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
