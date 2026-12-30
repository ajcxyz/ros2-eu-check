"""Read a ROS 2 workspace from disk. Nothing in it is executed."""

from __future__ import annotations

import hashlib
import os
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path

MAX_BYTES = 5_000_000
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
IGNORE_MARKERS = {"COLCON_IGNORE", "AMENT_IGNORE", "CATKIN_IGNORE"}

RUN_TAGS = {"depend", "exec_depend", "run_depend"}
BUILD_TAGS = {
    "build_depend", "build_export_depend", "buildtool_depend", "buildtool_export_depend",
}


@dataclass
class Package:
    path: str
    name: str
    version: str
    licenses: list[str]
    maintainers: list[tuple[str, str]]
    run_deps: set[str] = field(default_factory=set)
    build_deps: set[str] = field(default_factory=set)


@dataclass
class RepoEntry:
    """One repository in a vcstool .repos file."""

    path: str
    line: int
    name: str
    type: str = ""
    url: str = ""
    version: str = ""


@dataclass
class Workspace:
    root: Path
    files: list[str] = field(default_factory=list)
    packages: list[Package] = field(default_factory=list)
    broken: list[tuple[str, str]] = field(default_factory=list)
    repos: list[RepoEntry] = field(default_factory=list)
    unread: list[str] = field(default_factory=list)

    def text(self, rel: str) -> str:
        path = self.root / rel
        if path.stat().st_size > MAX_BYTES:
            if rel not in self.unread:
                self.unread.append(rel)
            return ""
        return path.read_text(encoding="utf-8", errors="replace")

    def sha256(self, rel: str) -> str:
        digest = hashlib.sha256()
        with open(self.root / rel, "rb") as handle:
            for block in iter(lambda: handle.read(1 << 16), b""):
                digest.update(block)
        return digest.hexdigest()

    @property
    def external_deps(self) -> set[str]:
        """Names that packages need at run time and that are not in the workspace."""
        own = {p.name for p in self.packages}
        return {d for p in self.packages for d in p.run_deps} - own


def _condition_holds(condition: str | None) -> bool:
    """Evaluate the common $ROS_VERSION conditions. Keep a dependency when unsure."""
    if not condition:
        return True
    found = re.fullmatch(
        r"""\s*\$\{?ROS_VERSION\}?\s*(==|!=)\s*["']?(\d)["']?\s*""", condition
    )
    if not found:
        return True
    return (found[2] == "2") == (found[1] == "==")


def parse_package(text: str, rel: str) -> Package:
    # Entities are the one dangerous part of XML here, and package.xml never needs them.
    if "<!ENTITY" in text:
        raise ValueError("it declares XML entities, which this tool refuses to expand")
    root = ET.fromstring(text.lstrip("\ufeff").strip())
    if root.tag != "package":
        raise ValueError("the root element is not <package>")

    def value(tag: str) -> str:
        return " ".join((root.findtext(tag) or "").split())

    package = Package(
        path=rel,
        name=value("name"),
        version=value("version"),
        licenses=[" ".join((e.text or "").split()) for e in root.findall("license")],
        maintainers=[
            ((e.text or "").strip(), e.get("email", "").strip())
            for e in root.findall("maintainer")
        ],
    )
    if not package.name:
        raise ValueError("it has no <name>")
    for element in root:
        dep = (element.text or "").strip()
        if not dep or not _condition_holds(element.get("condition")):
            continue
        if element.tag in RUN_TAGS:
            package.run_deps.add(dep)
        elif element.tag in BUILD_TAGS:
            package.build_deps.add(dep)
    return package


def parse_repos(text: str, rel: str) -> list[RepoEntry]:
    """Read the small, fixed YAML layout of .repos files without a YAML library."""
    entries: list[RepoEntry] = []
    base = None
    inside = False
    for number, raw in enumerate(text.splitlines(), 1):
        line = re.sub(r"(^|\s)#.*$", "", raw).rstrip()
        if not line.strip():
            continue
        indent = len(line) - len(line.lstrip())
        key, _, val = line.strip().partition(": ")
        key = key.rstrip(":").strip("\"'")
        val = val.strip().strip("\"'")
        if indent == 0:
            inside = key == "repositories"
            base = None
        elif inside:
            if base is None:
                base = indent
            if indent <= base:
                entries.append(RepoEntry(rel, number, key))
            elif entries and key in ("type", "url", "version"):
                setattr(entries[-1], key, val)
    return entries


def load(root: Path) -> Workspace:
    ws = Workspace(root)
    for folder, dirs, names in os.walk(root):
        if IGNORE_MARKERS & set(names) and Path(folder) != root:
            dirs[:] = []
            continue
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for name in sorted(names):
            path = Path(folder, name)
            if path.is_symlink() or not path.is_file():
                continue
            ws.files.append(path.relative_to(root).as_posix())
    for rel in ws.files:
        if rel.rsplit("/", 1)[-1] == "package.xml":
            try:
                ws.packages.append(parse_package(ws.text(rel), rel))
            except (ET.ParseError, ValueError) as error:
                ws.broken.append((rel, str(error)))
        elif rel.endswith(".repos"):
            ws.repos.extend(parse_repos(ws.text(rel), rel))
    return ws


def load_underlay(paths: list[Path]) -> dict[str, Package]:
    """Installed ROS packages, for example from /opt/ros/jazzy."""
    found: dict[str, Package] = {}
    for base in paths:
        for path in sorted(base.glob("share/*/package.xml")):
            try:
                package = parse_package(
                    path.read_text(encoding="utf-8", errors="replace"), str(path)
                )
            except (ET.ParseError, ValueError, OSError):
                continue
            found.setdefault(package.name, package)
    return found
