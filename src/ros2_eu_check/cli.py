"""Command line."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, checks, sbom, workspace

DISCLAIMER = (
    "This lists gaps that can be seen in the files. It is not a conformity assessment and not "
    "legal advice, and no findings does not mean that the product is compliant."
)


def _text(report: checks.Report, show_all: bool) -> str:
    out = [f"{report.root}: {report.packages} ROS packages, {report.external} external run-time dependencies"]
    if report.sbom:
        out.append(f"SBOM: {report.sbom}")
    for level in checks.LEVELS:
        found = [f for f in report.findings if f.level == level]
        if not found:
            continue
        out += ["", f"{level.upper()}S ({len(found)})"]
        shown: dict[str, int] = {}
        for f in found:
            shown[f.id] = shown.get(f.id, 0) + 1
            if shown[f.id] > 5 and not show_all:
                continue
            place = f.path + (f":{f.line}" if f.line else "")
            out.append(f"  {f.id}  {place + ': ' if place else ''}{f.message}")
            out.append(f"          [{f.reference}]")
        out += [f"  {k}  ... and {n - 5} more, see --all" for k, n in shown.items() if n > 5 and not show_all]
    if report.not_checked:
        out += ["", "NOT CHECKED"] + [f"  {x}" for x in report.not_checked]
    out += ["", ", ".join(f"{report.count(x)} {x}{'' if report.count(x) == 1 else 's'}" for x in checks.LEVELS), DISCLAIMER]
    return "\n".join(out)


def _escape(value: str, prop: bool = False) -> str:
    value = value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    return value.replace(":", "%3A").replace(",", "%2C") if prop else value


def _github(report: checks.Report) -> str:
    """Workflow commands, which GitHub shows as annotations in a pull request."""
    out = []
    for f in report.findings:
        props = [f"title={_escape(f.id, True)}"]
        if f.path:
            props.append(f"file={_escape(f.path, True)}")
        if f.line:
            props.append(f"line={f.line}")
        kind = "notice" if f.level == "note" else f.level
        out.append(f"::{kind} {','.join(props)}::{_escape(f'{f.message} [{f.reference}]')}")
    return "\n".join(out + [DISCLAIMER])


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="ros2-eu-check", description="Check a ROS 2 workspace and its SBOM for gaps against EU product rules.", epilog=DISCLAIMER)
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="look for gaps")
    check.add_argument("path", nargs="?", default=".", type=Path)
    check.add_argument("--sbom", type=Path, help="CycloneDX JSON or SPDX 2.x JSON file to check against the workspace")
    check.add_argument("--format", choices=("text", "json", "github"), default="text")
    check.add_argument("--fail-on", choices=("error", "warning", "never"), default="error", help="exit with 1 from this level on (default: error)")
    check.add_argument("--all", action="store_true", help="show every finding in the text output")

    make = sub.add_parser("sbom", help="write a CycloneDX 1.6 SBOM of the declared ROS packages")
    make.add_argument("path", nargs="?", default=".", type=Path)
    make.add_argument("-o", "--output", type=Path, help="file to write (default: standard output)")
    make.add_argument("--underlay", type=Path, action="append", default=[], help="installed ROS folder that gives the versions of dependencies, for example /opt/ros/jazzy")
    make.add_argument("--repos", action="append", default=[], metavar="FILE", help="use only this .repos file, relative to the workspace (default: all of them)")
    make.add_argument("--name", help="product name (default: name of the folder)")
    make.add_argument("--product-version", default="", help="product version")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    root = args.path.resolve()
    if not root.is_dir():
        print(f"ros2-eu-check: {args.path} is not a folder", file=sys.stderr)
        return 2
    try:
        ws = workspace.load(root)
        if args.command == "check":
            text = args.sbom.read_text(encoding="utf-8", errors="replace") if args.sbom else None
            report = checks.run(ws, text, str(args.sbom or ""))
            if args.format == "json":
                print(json.dumps({"tool": f"ros2-eu-check {__version__}", "disclaimer": DISCLAIMER, **report.as_dict()}, indent=2))
            else:
                print(_github(report) if args.format == "github" else _text(report, args.all))
            bad = report.count("error") + (report.count("warning") if args.fail_on == "warning" else 0)
            return int(bool(bad) and args.fail_on != "never")

        for folder in args.underlay:
            if not (folder / "share").is_dir():
                print(f"ros2-eu-check: {folder} has no share folder, so it is not an installed ROS folder", file=sys.stderr)
                return 2
        if not ws.packages:
            print("ros2-eu-check: no readable package.xml found, no SBOM written", file=sys.stderr)
            return 2
        files = {e.path for e in ws.repos}
        if args.repos:
            wrong = [r for r in args.repos if r not in files]
            if wrong:
                print(f"ros2-eu-check: no repositories found in {', '.join(wrong)}", file=sys.stderr)
                return 2
            ws.repos = [e for e in ws.repos if e.path in args.repos]
        elif len(files) > 1:
            print(f"{len(files)} .repos files are merged. Use --repos to choose the one you build from: {', '.join(sorted(files))}", file=sys.stderr)
        bom = sbom.generate(ws, workspace.load_underlay(args.underlay), args.name or root.name, args.product_version)
        output = json.dumps(bom, indent=2) + "\n"
        if args.output:
            args.output.write_text(output, encoding="utf-8")
        else:
            print(output, end="")
        unknown = sum("version" not in c for c in bom["components"])
        print(f"{len(bom['components'])} components, {unknown} without a version." + (" Use --underlay to add versions." if unknown and not args.underlay else ""), file=sys.stderr)
        for rel, reason in ws.broken:
            print(f"left out: {rel}: {reason}", file=sys.stderr)
        return 0
    except OSError as error:
        print(f"ros2-eu-check: {error}", file=sys.stderr)
        return 2
