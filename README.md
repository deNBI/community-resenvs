# community-resenvs

## Molecule check

The workflow `.github/workflows/molecule-check.yml` deploys an Ansible playbook from any Git repository into a plain `ubuntu:24.04` container (only `python3` and `systemd` are added) and checks it:

1. **Converge**: run the playbook. Fails if the playbook does not install everything it needs.
2. **Idempotence**: run it again; reported as a warning, does not fail the job.
3. **Verify**: optional HTTP check (`check_url`) inside the container.
4. **Trivy**: vulnerability scan of the deployed system.

Results appear in the job summary and as the `molecule-reports` artifact.

### Run manually

Actions → *Molecule check* → *Run workflow*:

| Input | Default | Description |
|---|---|---|
| `repository` | – | Git URL of the repo with the playbook |
| `ref` | default branch | Branch, tag or commit |
| `playbook` | auto | Playbook path inside the repo (see below) |
| `extra_vars` | `location_url=test` | Passed to `ansible-playbook -e` |
| `check_url` | `http://localhost:3838/test/` | Must answer 200; empty to skip |
| `image` | `ubuntu:24.04` | Base image |
| `fail_on_vulns` | `false` | Fail on HIGH/CRITICAL findings |

### Playbook detection

If `playbook` is empty, `.github/molecule-check/detect_playbook.py` picks the first existing file of
`playbook.yaml`, `playbook.yml`, `site.yaml`, `site.yml`, `main.yaml`, `main.yml`, `deploy.yaml`, `deploy.yml`.
Otherwise it uses the only YAML file in the repo root or `playbooks/` that looks like a playbook;
if there are several or none, the job fails and asks for the input.

The host group comes from `hosts:` (following `import_playbook`). The container joins only the first group;
plays for other groups are skipped with a warning.

### Call from another repository

```yaml
jobs:
  molecule:
    uses: deNBI/community-resenvs/.github/workflows/molecule-check.yml@main
    with:
      repository: https://github.com/${{ github.repository }}.git
      ref: ${{ github.sha }}
```

### Run locally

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
