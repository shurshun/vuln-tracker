#!/usr/bin/env python3
"""Verify release metadata without executing application code."""

import argparse
import re
import tomllib
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--request", action="store_true")
    args = parser.parse_args()

    project = tomllib.loads(Path("pyproject.toml").read_text())["project"]
    lock = tomllib.loads(Path("uv.lock").read_text())
    version = project["version"]
    if not re.fullmatch(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", version):
        raise SystemExit("Expected a stable semantic version")
    packages = [pkg for pkg in lock["package"] if pkg["name"] == project["name"]]
    if len(packages) != 1 or packages[0]["version"] != version:
        raise SystemExit("Project and uv.lock versions differ")

    if args.request:
        marker = Path(".github/release-version").read_text()
        if marker not in {version, version + "\n"}:
            raise SystemExit("Release request does not match the project and lock versions")

    print(version)


if __name__ == "__main__":
    main()
