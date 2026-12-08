"""Find the playbook in a repo and its host group; prints KEY=VALUE lines for GITHUB_ENV."""
import re
import sys
from pathlib import Path

import yaml

CANDIDATES = [
    "playbook.yaml", "playbook.yml", "site.yaml", "site.yml",
    "main.yaml", "main.yml", "deploy.yaml", "deploy.yml",
]


def load(path):
    try:
        data = yaml.safe_load(path.read_text())
    except (yaml.YAMLError, UnicodeDecodeError):
        return None
    return data if isinstance(data, list) else None


def is_playbook(path):
    plays = load(path)
    return bool(plays) and all(
        isinstance(p, dict) and ("hosts" in p or "import_playbook" in p or "ansible.builtin.import_playbook" in p)
        for p in plays
    )


def host_groups(path, seen=None):
    seen = seen or set()
    if path in seen:
        return []
    seen.add(path)
    groups = []
    for play in load(path) or []:
        imported = play.get("import_playbook") or play.get("ansible.builtin.import_playbook")
        if imported and "{{" not in imported:
            groups += host_groups((path.parent / imported).resolve(), seen)
            continue
        hosts = play.get("hosts", "all")
        for pattern in hosts if isinstance(hosts, list) else [hosts]:
            for part in re.split(r"[:,]", str(pattern)):
                part = part.strip()
                if part and not part.startswith(("!", "&")) and "{{" not in part:
                    groups.append(part)
    return groups


def main(repo, explicit):
    repo = Path(repo).resolve()
    if explicit:
        playbook = repo / explicit
        if not playbook.is_file():
            sys.exit(f"::error::Playbook '{explicit}' not found")
    else:
        playbook = next((repo / c for c in CANDIDATES if (repo / c).is_file() and is_playbook(repo / c)), None)
        if playbook is None:
            found = sorted(
                p for p in list(repo.glob("*.y*ml")) + list(repo.glob("playbooks/*.y*ml")) if is_playbook(p)
            )
            if len(found) != 1:
                names = ", ".join(str(p.relative_to(repo)) for p in found) or "none"
                sys.exit(f"::error::Cannot choose a playbook (found: {names}); set the 'playbook' input")
            playbook = found[0]

    groups = list(dict.fromkeys(host_groups(playbook))) or ["all"]
    if len(groups) > 1:
        print(f"::warning::Playbook targets several groups {groups}; using '{groups[0]}', plays for other groups are skipped", file=sys.stderr)
    print(f"::notice::Playbook {playbook.relative_to(repo)}, host group {groups[0]}", file=sys.stderr)
    print(f"TARGET_PLAYBOOK={playbook}")
    print(f"HOST_GROUP={groups[0]}")


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else "")
