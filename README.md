# Community Research Environments

This is a collection of community-maintained definitions of **research environments**, ready-to-deploy software environment e.g. packages, applications etc. for use across different platforms and infrastructures, including SimpleVM.

In each directory you will find the definition of the research environments in the `meta.yaml`, where the repository of the software and its version is specified.

## How to contribute your software as a research environment

- [Contribution](#contribution): Preparation, requirements and local testing.
- [Review](#review): Pull request, validation and integration.
- [Maintenance](#maintenance): Responsibilities and updates.

### Contribution

#### Getting started

Fork this repository and create or update a Research Environment Definition.

Use the [example definition](simplevm_shiny/metadata.yaml) as a reference.

#### Requirements

Each Research Environment Definition requires:

- A complete `metadata.yaml`
- Installation files, if needed
- Basic functional tests
- At least one maintainer

Application source code remains in the referenced repository.

#### Metadata

The `metadata.yaml` defines the configuration, source and display information of a Research Environment.

##### `info`

| Field | Description |
|---|---|
| `template_name` | Unique environment identifier. |
| `port` | Port used by the web service. |
| `meta_file_version` | Metadata format version. |

##### `source`

| Field | Description |
|---|---|
| `repo_url` | URL of the source Git repository. |
| `repo_sha` | Commit SHA identifying the source revision. |

Pin the source to a specific commit to ensure traceability and reproducibility.

##### `information_for_display`

| Field | Description |
|---|---|
| `title` | Display name. |
| `description` | Brief description of the environment. |
| `version` | Environment version. |
| `license` | Applicable software license. |
| `license_file` | Reference to the license file. |
| `logo_url` | URL of the software logo. |
| `info_url` | Project website or documentation. |
| `disclaimer` | Additional legal notices, if applicable. |

Ensure that the software license permits the intended use and distribution.

#### Local testing

Use the provided testing environment to verify the build and functionality before submitting a contribution.

See the [local testing instructions](README.md#local-checks).

### Review

#### Pull request

Submit a pull request against `main`. Describe the contribution, provide test results and identify the maintainer.

#### Automated checks

Each new or updated definition undergoes automated checks:

- Linting and validation
- Build and functional testing
- Security scanning

Resolve failing checks before approval.

#### Independent review

The core team reviews contributions based on:

- License and provenance
- Build and functionality
- Basic functional tests
- Security findings

#### Integration

Approved definitions are merged into the repository and made available to consuming platforms.

### Maintenance

#### Maintainer responsibilities

Maintainers are responsible for the functionality, security and compatibility of their Research Environment Definitions.

#### Updates

Maintenance may be triggered by:

- **Security:** CVEs and patches
- **Software updates:** New upstream releases
- **Compatibility:** Dependency or infrastructure changes

Updates follow the same contribution and review process.

_If you have any questions feel free to contact the repository owners._

---

Further details of this repository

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
