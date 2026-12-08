"""Helpers shared by the local check scripts."""
import re
import shutil
import subprocess
import sys

GREEN, RED, RESET = "\033[32m", "\033[31m", "\033[0m"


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


def label(repo, ref, sha):
    name = "_".join(re.sub(r"\.git$", "", repo.rstrip("/")).replace(":", "/").split("/")[-2:])
    raw = f"{name}_{sha[:7]}" if sha.startswith(ref or "\0") else f"{name}_{ref or 'default'}_{sha[:7]}"
    return re.sub(r"[^A-Za-z0-9._-]+", "-", raw)
