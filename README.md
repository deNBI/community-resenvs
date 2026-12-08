# community-resenvs

## Checks for playbook repositories

Two independent workflows check a playbook repository given by URL. Each can be run manually (Actions → *Run workflow*) or called from another repository.

| Workflow | What it does |
|---|---|
| `megalinter-check.yml` | Static scan: ansible-lint, secrets, dependency CVEs, IaC checks |
| `molecule-check.yml` | Deploys the playbook into a container and scans the result |

Both accept `ref` as branch, tag, commit SHA (short or full) or `refs/pull/<n>/head`.

## MegaLinter check

Runs the [MegaLinter](https://megalinter.io) `security` flavor on the target repository.
If the repository has no ansible-lint config, `.github/megalinter/ansible-lint.yml` is used (profile `production`).

| Input | Default | Description |
|---|---|---|
| `repository` | – | Git URL of the repo to scan |
| `ref` | default branch | Ref to scan |
| `fail_on_errors` | `false` | Fail the job if MegaLinter reports errors |

Results appear in the job summary and as the artifact `megalinter-reports_<owner>_<repo>_<ref>_<sha>` (logs per linter, SARIF).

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

## Run Molecule locally

The scenario lives in `.github/molecule-check/`; run Molecule from there.

```bash
cd .github/molecule-check
pip install molecule "molecule-plugins[docker]" ansible-core docker
ansible-galaxy collection install community.docker ansible.posix
git clone <repo-url> /tmp/target
export TARGET_PLAYBOOK=/tmp/target/playbook.yaml HOST_GROUP=<hosts-of-playbook> \
       EXTRA_VARS="location_url=test" CHECK_URL=http://localhost:3838/test/
molecule create && molecule converge && molecule idempotence && molecule verify
molecule destroy
```
