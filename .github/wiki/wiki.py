#!/usr/bin/env python3
"""Checks the links between the documents and copies the documents to the wiki.

    python3 .github/wiki/wiki.py                  check only
    python3 .github/wiki/wiki.py OUT OWNER/REPO   check, then write the wiki into OUT

The pages are README.md (as Home), the other .md files of the root folder, and
docs/*.md. Links between them become links between wiki pages; links to other
files go to the files on main. The same file is in all repositories of Snake.
"""

import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SKIP = {"CLAUDE.md", "AGENTS.md"}
FENCE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
# Code between backticks (left as it is), or a link.
LINK = re.compile(r"((?<!`)(`+)(?!`).*?(?<!`)\2(?!`))|(!?)\[((?:[^\[\]`]|`[^`]*`|\[[^\]]*\]\([^)]*\))*)\]\(<?([^)\s>]+)>?((?:\s+\"[^\"]*\")?)\)")
REFERENCE = re.compile(r"^ {0,3}\[([^\]]+)\]:\s+(\S+)")
PICTURES = {".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp"}


def pages():
    files = sorted(p for p in ROOT.glob("*.md") if p.name not in SKIP)
    files += sorted((ROOT / "docs").glob("*.md"))
    out = {}
    for p in files:
        name = "Home" if p == ROOT / "README.md" else p.stem
        if name in out.values():
            sys.exit(f"two documents would be the wiki page {name}")
        out[p] = name
    return out


def split_code(text):
    """Yields (line, is it in a code block)."""
    fence = None
    for line in text.split("\n"):
        m = FENCE.match(line)
        if fence:
            yield line, True
            if m and m[1][0] == fence[0] and len(m[1]) >= len(fence) and not line.strip(" `~"):
                fence = None
        elif m:
            fence = m[1]
            yield line, True
        else:
            yield line, False


def plain(heading):
    heading = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading)
    return heading.replace("`", "").replace("**", "").strip()


def anchors(text):
    """The anchors GitHub gives the headings of a document."""
    seen, out = {}, set()
    for line, code in split_code(text):
        m = None if code else re.match(r"^#{1,6}\s+(.*?)\s*#*$", line)
        if not m:
            continue
        slug = re.sub(r"[^\w\- ]", "", plain(m[1]).lower()).replace(" ", "-")
        n = seen.get(slug, 0)
        seen[slug] = n + 1
        out.add(f"{slug}-{n}" if n else slug)
    return out


def title(text, name):
    for line, code in split_code(text):
        if not code and line.startswith("# "):
            return plain(line[2:])
    return name


def convert(path, text, names, found, repo, errors):
    where = path.relative_to(ROOT)

    def target(to, picture, number):
        if re.match(r"^[a-z][a-z0-9+.-]*:", to, re.I) or to.startswith("//"):
            return to
        file, _, part = to.partition("#")
        dest = (path.parent / file).resolve() if file else path
        if not dest.exists() or ROOT not in [dest, *dest.parents]:
            errors.append(f"{where}:{number}: there is no {file}")
            return to
        if part and dest.suffix == ".md":
            if dest not in found:
                found[dest] = anchors(dest.read_text("utf-8"))
            if part not in found[dest]:
                errors.append(f"{where}:{number}: {file or where} has no heading #{part}")
        tail = f"#{part}" if part else ""
        if not file:
            return to
        if dest in names:
            return f"https://github.com/{repo}/wiki/{names[dest]}{tail}"
        inside = dest.relative_to(ROOT).as_posix()
        if picture or dest.suffix.lower() in PICTURES:
            return f"https://raw.githubusercontent.com/{repo}/main/{inside}"
        kind = "tree" if dest.is_dir() else "blob"
        return f"https://github.com/{repo}/{kind}/main/{inside}{tail}"

    lines = []
    for number, (line, code) in enumerate(split_code(text), 1):
        if not code:
            line = LINK.sub(lambda m: m[1] or f"{m[3]}[{m[4]}]({target(m[5], m[3], number)}{m[6]})", line)
            m = REFERENCE.match(line)
            if m and not m[1].startswith("^"):
                line = line.replace(m[2], target(m[2], "", number), 1)
        lines.append(line)
    return "\n".join(lines)


def main():
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else None
    repo = sys.argv[2] if len(sys.argv) > 2 else "OWNER/REPO"
    names, found, errors, written = pages(), {}, [], {}
    for path, name in names.items():
        written[name] = convert(path, path.read_text("utf-8"), names, found, repo, errors)
    if errors:
        sys.exit("\n".join(errors))
    print(f"{len(names)} documents, all links between them lead somewhere")
    if out is None:
        return
    for old in out.glob("*.md"):
        old.unlink()
    for name, text in written.items():
        (out / f"{name}.md").write_text(text, "utf-8")
    # In the order in which the start page names them.
    start = written["Home"]
    menu = []
    for path, name in names.items():
        link = f"https://github.com/{repo}/wiki/{name}"
        at = re.search(re.escape(link) + r"[)#]", start)
        place = -1 if name == "Home" else at.start() if at else len(start)
        menu.append((place, f"- [{'Start' if name == 'Home' else title(path.read_text('utf-8'), name)}]({link})"))
    menu = [line for _, line in sorted(menu)]
    (out / "_Sidebar.md").write_text("\n".join(menu) + "\n", "utf-8")
    (out / "_Footer.md").write_text(
        f"Copied from the documents in [{repo}](https://github.com/{repo}) after each change. "
        "Changes made here are lost: change the documents there.\n", "utf-8")


if __name__ == "__main__":
    main()
