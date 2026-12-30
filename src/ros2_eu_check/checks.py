"""The checks. Each finding says what was seen and which text it relates to."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from datetime import date

from . import sbom as sbom_module
from .workspace import Workspace

LEVELS = ("error", "warning", "note")

CRA_SBOM = "CRA Annex I Part II (1)"
CRA_CONTACT = "CRA Annex I Part II (5) and (6), Annex II (2)"
CRA_SUPPORT = "CRA Annex II (7)"
CRA_UPDATES = "CRA Annex I Part II (2)"
CRA_ACCESS = "CRA Annex I Part I (2)"
MACHINERY = "Machinery Regulation Annex III 1.1.9"
GOOD_PRACTICE = "Good practice, not named in the law"
NTIA = "NTIA minimum elements (2021), not named in the law"

# End of life from https://docs.ros.org/en/rolling/Releases.html, read on 2026-12-30.
# Where only a month is published, the last day of that month is used.
DISTRO_EOL = {
    "ardent": date(2018, 12, 31), "bouncy": date(2019, 7, 31), "crystal": date(2019, 12, 31),
    "dashing": date(2021, 5, 31), "eloquent": date(2020, 11, 30), "foxy": date(2023, 6, 20),
    "galactic": date(2022, 12, 9), "humble": date(2027, 5, 31), "iron": date(2024, 12, 4),
    "jazzy": date(2029, 5, 31), "kilted": date(2026, 11, 30), "lyrical": date(2031, 5, 31),
}
DISTRO = "|".join(DISTRO_EOL)
DISTRO_USE = re.compile(
    rf"/opt/ros/({DISTRO})\b|\bros-({DISTRO})-|\bROS_DISTRO[=: ]+[\"']?({DISTRO})\b"
    rf"|\b(?:ros|osrf/ros|ros2|rostooling/setup-ros-docker):[\w.-]*?({DISTRO})\b"
)
PLACEHOLDER = re.compile(r"\b(todo|fixme|tbd)\b|license declaration", re.I)
LIMIT_KEYS = re.compile(
    r"^\s*(?:-\s*)?[\"']?(\w*(?:max|min)_(?:\w*_)?(?:vel|velocity|speed|acc|accel|acceleration|decel|effort|torque|force|jerk)\w*"
    r"|has_(?:velocity|acceleration|effort|jerk)_limits|\w*(?:safety|protective|collision_monitor|e_?stop)\w*)[\"']?\s*:",
    re.I | re.M,
)
URDF_LIMITS = re.compile(r"<(?:\w+:)?(?:limit|safety_controller)\b")


@dataclass
class Finding:
    id: str
    level: str
    message: str
    reference: str
    path: str = ""
    line: int = 0


@dataclass
class Report:
    root: str
    packages: int = 0
    external: int = 0
    sbom: str = ""
    findings: list[Finding] = field(default_factory=list)
    not_checked: list[str] = field(default_factory=list)
    safety_candidates: list[dict] = field(default_factory=list)

    def add(self, *args, **kwargs) -> None:
        self.findings.append(Finding(*args, **kwargs))

    def count(self, level: str) -> int:
        return sum(f.level == level for f in self.findings)

    def as_dict(self) -> dict:
        return asdict(self)


def _some(names: list[str], limit: int = 5) -> str:
    names = sorted(set(names))
    more = f" and {len(names) - limit} more" if len(names) > limit else ""
    return ", ".join(names[:limit]) + more


def _is_dockerfile(rel: str) -> bool:
    name = rel.rsplit("/", 1)[-1].lower()
    return name in ("dockerfile", "containerfile") or name.startswith("dockerfile.") or name.endswith(".dockerfile")


def check_packages(ws: Workspace, report: Report) -> None:
    for rel, reason in ws.broken:
        report.add("PKG001", "error", f"package.xml cannot be read: {reason}.", CRA_SBOM, rel)
    for p in ws.packages:
        if not p.version or p.version == "0.0.0":
            report.add("PKG002", "warning", f"{p.name} has no real version ({p.version or 'none'}), so an SBOM cannot tell its releases apart.", CRA_SBOM, p.path)
        if not any(p.licenses) or any(PLACEHOLDER.search(x) for x in p.licenses):
            report.add("PKG003", "warning", f"{p.name} has no licence, or still has the template text.", GOOD_PRACTICE, p.path)
        if not p.maintainers or any(PLACEHOLDER.search(" ".join(m)) or m[1].endswith("@todo.todo") for m in p.maintainers):
            report.add("PKG004", "warning", f"{p.name} has no maintainer, or still has the template text.", GOOD_PRACTICE, p.path)


def check_repos(ws: Workspace, report: Report) -> None:
    for e in ws.repos:
        if re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", e.version):
            continue
        if re.fullmatch(r"(?:[\w-]+[-/_])?v?\d+(?:\.\d+)+(?:[-.+]\w+)*", e.version):
            continue  # looks like a release tag
        what = f"follows '{e.version}', which looks like a branch" if e.version else "has no version"
        report.add("DEP001", "warning", f"{e.name} {what}. Two builds can contain different code. Pin a commit or a release tag.", CRA_SBOM, e.path, e.line)


def check_images(ws: Workspace, report: Report) -> None:
    for rel in filter(_is_dockerfile, ws.files):
        args: dict[str, str] = {}
        stages: set[str] = set()
        for number, line in enumerate(ws.text(rel).splitlines(), 1):
            arg = re.match(r"\s*ARG\s+(\w+)=[\"']?([^\s\"']*)", line, re.I)
            if arg:
                args[arg[1]] = arg[2]
                continue
            match = re.match(r"\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?", line, re.I)
            if not match:
                continue
            image = re.sub(
                r"\$\{?(\w+)(?::-([^}]*))?\}?", lambda m: args.get(m[1]) or m[2] or m[0], match[1]
            )
            local = image.lower() in stages
            if match[2]:
                stages.add(match[2].lower())
            if local or image == "scratch" or "@sha256:" in image:
                continue
            if "$" in image:
                report.not_checked.append(f"{rel}:{number}: the base image {image} is set only at build time.")
                continue
            tag = image.rsplit("/", 1)[-1].partition(":")[2]
            if tag in ("", "latest"):
                report.add("IMG001", "warning", f"Base image {image} has no fixed tag, so its content changes without notice.", CRA_SBOM, rel, number)
            else:
                report.add("IMG002", "note", f"Base image {image} is not pinned to a digest (@sha256:...). Tags can move.", GOOD_PRACTICE, rel, number)
            _distro(image.replace("ros2:", "ros:"), rel, number, report)


def _distro(text: str, rel: str, number: int, report: Report) -> None:
    seen = {f.message for f in report.findings if f.path == rel}
    for match in DISTRO_USE.finditer(text):
        name = next(filter(None, match.groups()))
        end = DISTRO_EOL[name]
        days = (end - report_date()).days
        if days < 0:
            args = ("EOL001", "error", f"ROS 2 {name.capitalize()} has had no security updates since its end of life on {end}.")
        elif days < 365:
            args = ("EOL002", "warning", f"ROS 2 {name.capitalize()} reaches its end of life on {end}. Plan the move, or your own updates.")
        else:
            continue
        if args[2] not in seen:
            seen.add(args[2])
            report.add(*args, CRA_UPDATES, rel, number)


def report_date() -> date:
    return date.today()


def check_distro_scripts(ws: Workspace, report: Report) -> None:
    for rel in ws.files:
        if _is_dockerfile(rel) or rel.endswith((".sh", ".bash")) or re.search(r"(^|/)(docker-)?compose[\w.-]*\.ya?ml$", rel):
            for number, line in enumerate(ws.text(rel).splitlines(), 1):
                if not line.lstrip().startswith(("#", "FROM", "from")):
                    _distro(line, rel, number, report)


def check_disclosure(ws: Workspace, report: Report) -> None:
    policy = next((r for r in ws.files if re.fullmatch(r"(?:\.github/|docs/)?security(?:\.\w+)?", r, re.I)), None)
    if policy is None:
        report.add("SEC001", "warning", "No SECURITY.md. People who find a vulnerability need a contact address and a disclosure policy. If yours is published elsewhere, ignore this.", CRA_CONTACT)
        return
    text = ws.text(policy)
    if not re.search(r"[\w.+-]+@[\w-]+\.\w+|https?://|report a vulnerability", text, re.I):
        report.add("SEC002", "warning", "The security policy names no contact address or reporting page.", CRA_CONTACT, policy)
    if not any("support" in part.lower() and re.search(r"\b20\d\d\b", part) for part in re.split(r"\n\s*\n", text)):
        report.add("SEC003", "note", "The security policy gives no year until which security updates are offered. The law asks for the end date of the support period.", CRA_SUPPORT, policy)


def check_sros(ws: Workspace, report: Report) -> None:
    for rel in ws.files:
        if rel.endswith((".sh", ".bash", ".py", ".yaml", ".yml", ".env", ".xml", ".service")) or _is_dockerfile(rel):
            if "ROS_SECURITY_ENABLE" in ws.text(rel):
                return
    report.add("NET001", "note", "No sign of SROS 2 (ROS_SECURITY_ENABLE). By default, anybody on the same network can publish and read ROS 2 topics. Say in your risk assessment how the robot is protected.", CRA_ACCESS)


def find_safety_candidates(ws: Workspace, report: Report) -> None:
    for rel in ws.files:
        if rel.endswith((".urdf", ".xacro")):
            reason = "joint limits" if URDF_LIMITS.search(ws.text(rel)) else ""
        elif rel.endswith((".yaml", ".yml")) and not rel.startswith("."):
            keys = {m[1] for m in LIMIT_KEYS.finditer(ws.text(rel))}
            reason = _some(list(keys), 3) if keys else ""
        else:
            continue
        if reason:
            report.safety_candidates.append({"path": rel, "sha256": ws.sha256(rel), "reason": reason})
    if report.safety_candidates:
        report.add("MCH001", "note", f"{len(report.safety_candidates)} files set motion limits or name safety functions. The law asks you to identify software and data that matter for safety and to protect them. Decide which of these files belong to that list.", MACHINERY)


def check_sbom(ws: Workspace, text: str | None, name: str, report: Report) -> None:
    if text is None:
        report.not_checked.append("No SBOM was given. Create one with 'ros2-eu-check sbom', or pass yours with --sbom.")
        return
    try:
        bom = sbom_module.read(text)
    except ValueError as error:
        report.add("BOM001", "error", f"The SBOM cannot be read: {error}.", CRA_SBOM, name)
        return
    report.sbom = f"{bom.format}, {bom.total} components"
    if not bom.total:
        report.add("BOM002", "error", "The SBOM lists no components.", CRA_SBOM, name)
        return
    wanted = {p.name for p in ws.packages} | ws.external_deps
    absent = [d for d in wanted if not sbom_module.contains(bom.names, d)]
    if absent:
        report.add("BOM003", "error", f"{len(absent)} of {len(wanted)} packages and run-time dependencies from package.xml are not in the SBOM by name: {_some(absent)}. The law asks for at least the top-level dependencies.", CRA_SBOM, name)
    for label, names in bom.missing.items():
        report.add("BOM004", "warning", f"{len(names)} of {bom.total} components have no {label}: {_some(names)}.", NTIA, name)
    for ok, what in ((bom.timestamp, "creation time"), (bom.author, "author or tool"), (bom.relations, "dependency relationships")):
        if not ok:
            report.add("BOM005", "warning", f"The SBOM has no {what}.", NTIA, name)


def run(ws: Workspace, sbom_text: str | None = None, sbom_name: str = "") -> Report:
    report = Report(root=ws.root.name, packages=len(ws.packages), external=len(ws.external_deps))
    check_packages(ws, report)
    check_repos(ws, report)
    check_images(ws, report)
    check_distro_scripts(ws, report)
    check_disclosure(ws, report)
    check_sros(ws, report)
    find_safety_candidates(ws, report)
    check_sbom(ws, sbom_text, sbom_name, report)
    if not ws.packages:
        report.not_checked.append("No package.xml was found, so the package checks did not run.")
    report.not_checked.extend(f"{rel} is larger than 5 MB and was not read." for rel in ws.unread)
    report.findings.sort(key=lambda f: (LEVELS.index(f.level), f.id, f.path, f.line))
    return report
