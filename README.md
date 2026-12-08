# community-resenvs

## Checks for playbook repositories

Two independent workflows check a playbook repository given by URL. Each can be run manually (Actions → *Run workflow*) or called from another repository.

| Workflow | What it does |
|---|---|
| `megalinter-check.yml` | Static scan: ansible-lint, secrets, dependency CVEs, IaC checks |
| `molecule-check.yml` | Deploys the playbook into a container and scans the result |

Both accept `ref` as branch, tag, commit SHA (short or full) or `refs/pull/<n>/head`.

## Metadata check

`metadata-check.yml` runs both checks automatically on pull requests and pushes to `main`
that add or change a `*/metadata.yaml` (or `.yml`, `.json`). Each changed file gets its own
MegaLinter and Molecule job; both fail the run on MegaLinter errors or newly introduced vulnerabilities.
The job `Metadata check result` runs on every PR and sums up all results: make it the required status check for `main`.

| Input | Taken from |
|---|---|
| `repository` | `source.repo_url` (must be a Git URL, not a `.tar.gz`/`.zip` archive) |
| `ref` | `source.repo_sha` (empty = default branch) |
| `check_url` | `http://localhost:<info.port>/test/` (default port 3838) |

## MegaLinter check

Runs the [MegaLinter](https://megalinter.io) `security` flavor on the target repository.
If the repository has no ansible-lint config, `.github/megalinter/ansible-lint.yml` is used (profile `production`).

| Input | Default | Description |
|---|---|---|
| `repository` | – | Git URL of the repo to scan |
| `ref` | default branch | Ref to scan |
| `fail_on_errors` | `false` | Fail the job if MegaLinter reports errors |

Results appear in the job summary and as the artifact `megalinter-reports_<owner>_<repo>_<ref>_<sha>` (logs per linter, SARIF).
The summary lists every finding with rule, `file:line` and a link to the rule documentation.

## Molecule check

The workflow `.github/workflows/molecule-check.yml` deploys an Ansible playbook from any Git repository into a plain `ubuntu:24.04` container (only `python3` and `systemd` are added) and checks it:

1. **Converge**: run the playbook. Fails if the playbook does not install everything it needs.
2. **Idempotence**: run it again; reported as a warning, does not fail the job.
3. **Verify**: optional HTTP check (`check_url`) inside the container.
4. **Trivy**: scans a snapshot taken before the playbook (baseline) and one after it; only vulnerabilities the playbook introduced are reported.

Results appear in the job summary and as the artifact `molecule-reports_<owner>_<repo>_<ref>_<sha>`.

### Inputs

| Input | Default | Description |
|---|---|---|
| `repository` | – | Git URL of the repo with the playbook |
| `ref` | default branch | Branch, tag, commit SHA (short or full) or `refs/pull/<n>/head` |
| `playbook` | auto | Playbook path inside the repo (see below) |
| `extra_vars` | `location_url=test` | Passed to `ansible-playbook -e` |
| `check_url` | `http://localhost:3838/test/` | Must answer 200; empty to skip |
| `image` | `ubuntu:24.04` | Base image |
| `severity` | `CRITICAL,HIGH` | Severities that are reported (and fail the job with `fail_on_vulns`) |
| `fail_on_vulns` | `false` | Fail if the playbook introduces vulnerabilities of these severities |
| `ignore_unfixed` | `true` | Do not count vulnerabilities without an available fix |

### Playbook detection

If `playbook` is empty, `.github/molecule-check/detect_playbook.py` picks the first existing file of
`playbook.yaml`, `playbook.yml`, `site.yaml`, `site.yml`, `main.yaml`, `main.yml`, `deploy.yaml`, `deploy.yml`.
Otherwise it uses the only YAML file in the repo root or `playbooks/` that looks like a playbook;
if there are several or none, the job fails and asks for the input.

The host group comes from `hosts:` (following `import_playbook`). The container joins only the first group;
plays for other groups are skipped with a warning.

## Call from another repository

```yaml
jobs:
  megalinter:
    uses: deNBI/community-resenvs/.github/workflows/megalinter-check.yml@main
    with:
      repository: https://github.com/${{ github.repository }}.git
      ref: ${{ github.sha }}
  molecule:
    uses: deNBI/community-resenvs/.github/workflows/molecule-check.yml@main
    with:
      repository: https://github.com/${{ github.repository }}.git
      ref: ${{ github.sha }}
```

## Local checks

The scripts in `.github/local-checks/` run the same checks as the CI workflows on your machine.
Requirements: Python 3.10+, Git and Docker (your user must be allowed to use Docker).
Reports are written to the current directory (`megalinter-reports_*/`, `molecule-reports_*/`).

### Run MegaLinter locally

```bash
python3 .github/local-checks/run_megalinter.py
```

The script asks for a repository URL or a local directory (default: current directory) and, for a URL, the branch.
A local directory is copied first, so uncommitted changes are scanned and nothing in it is modified.
No Python environment is needed; the first run downloads the MegaLinter image (several GB).

Without questions:

```bash
python3 .github/local-checks/run_megalinter.py --path ../my-playbook-repo
python3 .github/local-checks/run_megalinter.py --repo https://github.com/SimpleVM/simplevm-services-demo-shiny.git --ref main
```

The exit code is 1 if MegaLinter reports errors.

### Run Molecule locally

```bash
python3 .github/local-checks/run_molecule.py
```

The script asks for

1. the repository URL,
2. the branch (pick from the list or type a tag / commit SHA),
3. the Ubuntu version of the test container (22.04, 24.04 or 26.04),
4. whether to run the vulnerability scan (default: yes),
5. whether to keep the Python environment for later runs (default: yes).

If Python venv support is missing, the script stops and shows the package to install
(e.g. `sudo apt install python3.12-venv`). On first use it creates a Python environment
with Molecule in `~/.cache/resenv-molecule/venv`. Afterwards it deploys the playbook, checks idempotence and
`check_url`, scans for vulnerabilities introduced by the playbook and removes the container.
Reports are written to `./molecule-reports_<owner>_<repo>_<ref>_<sha>/`.

Without questions:

```bash
python3 .github/local-checks/run_molecule.py \
  --repo https://github.com/SimpleVM/simplevm-services-demo-jekyll.git --ref main --os 24.04
```

| Option | Default | Description |
|---|---|---|
| `--repo`, `--ref`, `--os` | asked | Repository, branch/tag/SHA, Ubuntu version |
| `--playbook` | auto-detect | Playbook path inside the repo |
| `--extra-vars` | `location_url=test` | Passed to `ansible-playbook -e` |
| `--check-url` | `http://localhost:3838/test/` | Must answer 200; `''` to skip |
| `--severity` | `CRITICAL,HIGH` | Severities to report |
| `--scan` / `--no-scan` | scan | Run or skip the vulnerability scan |
| `--fail-on-vulns` | – | Exit 1 if the playbook introduces vulnerabilities (otherwise a warning) |
| `--keep-container` | – | Keep the container for inspection (`molecule login`) |
| `--keep-venv` / `--remove-venv` | keep | Keep or delete the Python environment after the run |
| `--reinstall` | – | Recreate the Python environment |
