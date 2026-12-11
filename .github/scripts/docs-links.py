#!/usr/bin/env python3
"""Fail when a committed markdown file links a path this repository does not track.

`.gitignore` keeps most `*.md` files out of the tree. A link from a committed
file to an untracked one is therefore a dead link in a fresh clone, which is
what happened to `docs/ENGINE_MAINTAINERS_GUIDE.md` (#253). This check reads
every tracked `*.md`, resolves each relative link, and requires the target to
be tracked too. External links (`http`, `https`, `mailto`) and anchors are not
checked.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")


def git(*args: str) -> str:
    return subprocess.run(
        ["git", *args], capture_output=True, text=True, check=True
    ).stdout


def main() -> int:
    tracked = set(git("ls-files").splitlines())
    markdown = [path for path in tracked if path.endswith(".md")]
    failures: list[str] = []
    for path in markdown:
        base = Path(path).parent
        try:
            text = Path(path).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        for target in LINK.findall(text):
            if "://" in target or target.startswith(("#", "mailto:", "/")):
                continue
            if "::" in target:
                continue  # rustdoc intra-doc link, not a file
            target = target.split("#", 1)[0]
            if not target.endswith(".md"):
                continue  # tables and site routes are not files
            resolved = (base / target).as_posix()
            parts: list[str] = []
            for part in resolved.split("/"):
                if part in ("", "."):
                    continue
                if part == "..":
                    if parts:
                        parts.pop()
                    continue
                parts.append(part)
            resolved = "/".join(parts)
            if resolved not in tracked:
                failures.append(f"{path} -> {target} (not tracked: {resolved})")
    if failures:
        print("Untracked markdown links:")
        for line in failures:
            print(f"  {line}")
        print(f"docs-links: FAIL ({len(failures)} dead link(s))")
        return 1
    print(f"docs-links: ok ({len(markdown)} markdown file(s))")
    return 0


if __name__ == "__main__":
    sys.exit(main())
