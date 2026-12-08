#!/usr/bin/env python3
"""Build the check matrix from changed metadata files.

Usage: changed_metadata.py <file>...   (prints the matrix as JSON)
"""
import json
import re
import sys
from pathlib import Path

import yaml

ARCHIVE_RE = re.compile(r"\.(tar\.gz|tgz|tar|zip)$")


def entry(path: Path) -> dict:
    data = yaml.safe_load(path.read_text()) or {}  # JSON is valid YAML
    info, source = data.get("info") or {}, data.get("source") or {}
    url = str(source.get("repo_url") or "").strip()
    if not url:
        sys.exit(f"::error file={path}::source.repo_url is missing")
    if ARCHIVE_RE.search(url):
        sys.exit(f"::error file={path}::source.repo_url must be a Git URL, not an archive: {url}")
    port = info.get("port")
    return {
        "name": info.get("template_name") or path.parent.name,
        "file": str(path),
        "repository": url,
        "ref": str(source.get("repo_sha") or ""),
        "check_url": f"http://localhost:{port}/test/" if port else "http://localhost:3838/test/",
    }


def main() -> None:
    files = [Path(f) for f in sys.argv[1:] if Path(f).is_file()]
    print(json.dumps([entry(f) for f in files]))


if __name__ == "__main__":
    main()
