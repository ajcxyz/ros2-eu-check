"""Write a CycloneDX SBOM for a workspace, and read SBOMs from other tools."""

from __future__ import annotations

import json
import os
import re
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import quote

from . import __version__
from .workspace import Package, Workspace

# Licence texts from package.xml that are valid SPDX identifiers as they stand.
SPDX_IDS = {
    "0BSD", "AGPL-3.0-only", "AGPL-3.0-or-later", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause",
    "BSL-1.0", "CC0-1.0", "CC-BY-4.0", "CC-BY-SA-4.0", "EPL-2.0", "GPL-2.0-only",
    "GPL-2.0-or-later", "GPL-3.0-only", "GPL-3.0-or-later", "ISC", "LGPL-2.1-only",
    "LGPL-2.1-or-later", "LGPL-3.0-only", "LGPL-3.0-or-later", "MIT", "MIT-0", "MPL-2.0",
    "Unlicense", "Zlib",
}


def _purl(name: str, version: str) -> str:
    return f"pkg:generic/{quote(name, safe='')}" + (f"@{quote(version, safe='')}" if version else "")


def _repo_purl(url: str, version: str) -> str:
    match = re.fullmatch(r"(?:https://|git@)github\.com[/:]([\w.-]+)/([\w.-]+?)(?:\.git)?/?", url)
    if not match:
        return ""
    return f"pkg:github/{match[1]}/{match[2]}".lower() + (f"@{quote(version, safe='')}" if version else "")


def _component(package: Package, origin: str) -> dict:
    component = {
        "type": "library",
        "bom-ref": f"ros:{package.name}",
        "name": package.name,
        "purl": _purl(package.name, package.version),
        "properties": [{"name": "ros2-eu-check:origin", "value": origin}],
    }
    if package.version:
        component["version"] = package.version
    if package.maintainers and package.maintainers[0][0]:
        # The maintainer is the closest thing package.xml has to a supplier.
        component["supplier"] = {"name": package.maintainers[0][0]}
    licenses = [{"license": {"id" if x in SPDX_IDS else "name": x}} for x in package.licenses if x]
    if licenses:
        component["licenses"] = licenses
    return component


def generate(ws: Workspace, underlay: dict[str, Package], name: str, version: str) -> dict:
    own = {p.name: p for p in ws.packages}
    components = {n: _component(p, "workspace") for n, p in own.items()}
    graph: dict[str, list[str]] = {"product": [f"ros:{n}" for n in sorted(own)]}
    queue = sorted(own)
    while queue:
        current = queue.pop()
        source = own.get(current) or underlay.get(current)
        if source is None:
            continue
        graph[f"ros:{current}"] = [f"ros:{d}" for d in sorted(source.run_deps)]
        for dep in source.run_deps:
            if dep in components:
                continue
            if dep in underlay:
                components[dep] = _component(underlay[dep], "underlay")
                queue.append(dep)
            else:
                components[dep] = {
                    "type": "library", "bom-ref": f"ros:{dep}", "name": dep,
                    "purl": _purl(dep, ""),
                    "properties": [{"name": "ros2-eu-check:origin", "value": "declared, version unknown"}],
                }
    result = [components[n] for n in sorted(components)]
    seen = set()
    for entry in ws.repos:
        ref = f"vcs:{entry.url or entry.name}@{entry.version}"
        if ref in seen:
            continue
        seen.add(ref)
        item = {
            "type": "library", "bom-ref": ref, "name": entry.name,
            "properties": [{"name": "ros2-eu-check:origin", "value": entry.path}],
        }
        if entry.version:
            item["version"] = entry.version
        if entry.url:
            item["externalReferences"] = [{"type": "vcs", "url": entry.url}]
        if _repo_purl(entry.url, entry.version):
            item["purl"] = _repo_purl(entry.url, entry.version)
        result.append(item)
        graph["product"].append(ref)
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    now = datetime.fromtimestamp(int(epoch), timezone.utc) if epoch else datetime.now(timezone.utc)
    product = {"type": "application", "bom-ref": "product", "name": name}
    if version:
        product["version"] = version
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": [
                {"type": "application", "name": "ros2-eu-check", "version": __version__}
            ]},
            "component": product,
        },
        "components": result,
        "dependencies": [{"ref": k, "dependsOn": v} for k, v in sorted(graph.items())],
        # Declared dependencies only: system libraries inside the image are not in here.
        "compositions": [{"aggregate": "incomplete", "assemblies": ["product"]}],
    }


@dataclass
class Sbom:
    format: str
    names: set[str] = field(default_factory=set)
    total: int = 0
    missing: dict[str, list[str]] = field(default_factory=dict)
    timestamp: bool = False
    author: bool = False
    relations: bool = False


def read(text: str) -> Sbom:
    try:
        data = json.loads(text.lstrip("\ufeff"))
    except json.JSONDecodeError as error:
        raise ValueError(f"it is not JSON ({error.msg}, line {error.lineno})") from None
    if not isinstance(data, dict):
        raise ValueError("it is not a CycloneDX or SPDX document")
    try:
        if data.get("bomFormat") == "CycloneDX":
            return _read_cyclonedx(data)
        if str(data.get("spdxVersion", "")).startswith("SPDX-2"):
            return _read_spdx2(data)
    except (AttributeError, TypeError):
        raise ValueError("its structure does not follow the format it names") from None
    if "@context" in data:
        raise ValueError("SPDX 3 is not supported yet; use CycloneDX JSON or SPDX 2.x JSON")
    raise ValueError("it is neither CycloneDX JSON nor SPDX 2.x JSON")


def _flatten(components: list[dict]) -> list[dict]:
    result = []
    stack = list(components)
    while stack:
        item = stack.pop()
        result.append(item)
        stack.extend(item.get("components") or [])
    return result


def _read_cyclonedx(data: dict) -> Sbom:
    meta = data.get("metadata") or {}
    # Scanners list the files they read as components of type "file". Those are not dependencies.
    items = [c for c in _flatten(data.get("components") or []) if c.get("type") != "file"]
    sbom = Sbom(f"CycloneDX {data.get('specVersion', '?')}", total=len(items))
    sbom.timestamp = bool(meta.get("timestamp"))
    sbom.author = any(meta.get(k) for k in ("tools", "authors", "manufacturer", "manufacture", "supplier"))
    sbom.relations = any(d.get("dependsOn") for d in data.get("dependencies") or [])
    for item in items:
        name = str(item.get("name") or "")
        sbom.names.add(name)
        for label, present in (
            ("name", name),
            ("version", item.get("version")),
            ("supplier", item.get("supplier") or item.get("publisher") or item.get("manufacturer")
                or item.get("author") or item.get("authors")),
            ("identifier", item.get("purl") or item.get("cpe") or item.get("swid")),
        ):
            if not present:
                sbom.missing.setdefault(label, []).append(name or "(no name)")
    return sbom


def _read_spdx2(data: dict) -> Sbom:
    info = data.get("creationInfo") or {}
    relations = data.get("relationships") or []
    roots = set(data.get("documentDescribes") or []) | {
        r.get("relatedSpdxElement") for r in relations if r.get("relationshipType") == "DESCRIBES"
    }
    items = [p for p in data.get("packages") or [] if p.get("SPDXID") not in roots]
    sbom = Sbom(str(data["spdxVersion"]), total=len(items))
    sbom.timestamp = bool(info.get("created"))
    sbom.author = bool(info.get("creators"))
    sbom.relations = any(
        "DEPEND" in str(r.get("relationshipType")) or r.get("relationshipType") == "CONTAINS"
        for r in relations
    )
    empty = (None, "", "NOASSERTION", "NONE")
    for item in items:
        name = str(item.get("name") or "")
        sbom.names.add(name)
        identifiers = {r.get("referenceType") for r in item.get("externalRefs") or []}
        for label, present in (
            ("name", name),
            ("version", item.get("versionInfo") not in empty),
            ("supplier", item.get("supplier") not in empty or item.get("originator") not in empty),
            ("identifier", identifiers & {"purl", "cpe22Type", "cpe23Type", "swid"}),
        ):
            if not present:
                sbom.missing.setdefault(label, []).append(name or "(no name)")
    return sbom


def contains(names: set[str], dep: str) -> bool:
    """Match a ROS package name, also as the Debian package of any distribution."""
    if dep in names:
        return True
    dashed = dep.replace("_", "-").lower()
    return any(
        n.lower() == dashed or (n.startswith("ros-") and n.split("-", 2)[-1] == dashed) for n in names
    )
