import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from datetime import date
from io import StringIO
from pathlib import Path
from unittest import mock

from ros2_eu_check import checks, sbom, workspace
from ros2_eu_check.cli import main

PACKAGE = """<?xml version="1.0"?>
<package format="3">
  <name>{name}</name><version>{version}</version><description>x</description>
  <maintainer email="{email}">{person}</maintainer><license>{license}</license>
  {deps}
</package>"""


def package(name="arm_driver", version="1.2.0", person="Ana", email="ana@example.org", license="Apache-2.0", deps=""):
    return PACKAGE.format(**locals())


class Case(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        today = mock.patch.object(checks, "report_date", lambda: date(2026, 12, 30))
        today.start()
        self.addCleanup(today.stop)

    def write(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def report(self, sbom_text=None):
        return checks.run(workspace.load(self.root), sbom_text, "bom.json")

    def ids(self, sbom_text=None):
        return {f.id for f in self.report(sbom_text).findings}

    def cli(self, *args):
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main([str(a) for a in args])
        return code, out.getvalue(), err.getvalue()


class Packages(Case):
    def test_good_package(self):
        self.write("a/package.xml", package())
        self.assertFalse({i for i in self.ids() if i.startswith("PKG")})

    def test_template_package(self):
        self.write("a/package.xml", package(version="0.0.0", license="TODO: License declaration", email="user@todo.todo"))
        self.assertLessEqual({"PKG002", "PKG003", "PKG004"}, self.ids())

    def test_broken_and_hostile_xml(self):
        self.write("a/package.xml", "<package><name>x</package>")
        self.write("b/package.xml", '<!DOCTYPE p [<!ENTITY a "aaaa">]><package><name>&a;</name></package>')
        self.assertEqual([f.id for f in self.report().findings].count("PKG001"), 2)

    def test_colcon_ignore(self):
        self.write("a/package.xml", package())
        self.write("a/COLCON_IGNORE", "")
        self.assertEqual(self.report().packages, 0)

    def test_ros1_dependency_is_left_out(self):
        deps = '<depend condition="$ROS_VERSION == 1">roscpp</depend><depend condition="$ROS_VERSION == 2">rclcpp</depend>'
        self.write("a/package.xml", package(deps=deps))
        self.assertEqual(workspace.load(self.root).external_deps, {"rclcpp"})


class Pinning(Case):
    def test_repos(self):
        self.write("x.repos", f"""# comment
repositories:
  pinned:
    type: git
    url: https://github.com/a/pinned.git
    version: {'a' * 40}
  release:
    type: git
    url: https://github.com/a/release.git
    version: v1.2.3
  moving:
    type: git
    url: https://github.com/a/moving.git
    version: main  # branch
""")
        found = [f for f in self.report().findings if f.id == "DEP001"]
        self.assertTrue(any("'main'" in f.message and f.line == 11 for f in found))
        self.assertEqual(len(found), 1)

    def test_images(self):
        self.write("Dockerfile", f"""ARG DISTRO=foxy
FROM ros:${{DISTRO}} AS build
FROM build AS test
FROM ubuntu
FROM debian@sha256:{'0' * 64}
FROM $UNKNOWN
""")
        report = self.report()
        by_line = {(f.id, f.line) for f in report.findings if f.path == "Dockerfile"}
        self.assertEqual(by_line, {("IMG002", 2), ("EOL001", 2), ("IMG001", 4)})
        self.assertTrue(any("$UNKNOWN" in x for x in report.not_checked))

    def test_end_of_life(self):
        self.write("setup.sh", "source /opt/ros/humble/setup.bash\n# source /opt/ros/foxy/setup.bash\napt install ros-iron-nav2-core\n")
        found = {(f.id, f.line) for f in self.report().findings if f.path == "setup.sh"}
        self.assertEqual(found, {("EOL002", 1), ("EOL001", 3)})


class Security(Case):
    def test_policy(self):
        self.assertIn("SEC001", self.ids())
        self.write("SECURITY.md", "Please be nice.")
        self.assertLessEqual({"SEC002", "SEC003"}, self.ids())
        self.write("SECURITY.md", "Write to security@example.org.\n\nSupported with updates until December 2032.")
        self.assertFalse({i for i in self.ids() if i.startswith("SEC")})

    def test_safety_candidates(self):
        self.write("arm.urdf", '<robot><joint><limit velocity="1"/></joint></robot>')
        self.write("limits.yaml", "joint1:\n  max_velocity: 2.0\n")
        self.write("other.yaml", "rate: 5\n")
        found = self.report().safety_candidates
        self.assertEqual([c["path"] for c in found], ["arm.urdf", "limits.yaml"])
        self.assertEqual(len(found[0]["sha256"]), 64)


class Sbom(Case):
    def setUp(self):
        super().setUp()
        self.write("ws/a/package.xml", package("arm_driver", deps="<exec_depend>rclcpp</exec_depend><exec_depend>arm_msgs</exec_depend>"))
        self.write("ws/b/package.xml", package("arm_msgs"))
        self.write("ros/share/rclcpp/package.xml", package("rclcpp", "28.1.0", deps="<depend>rcl</depend>"))
        self.write("ros/share/rcl/package.xml", package("rcl", "9.2.0"))
        self.write("ros/share/unused/package.xml", package("unused"))

    def make(self, *extra):
        code, out, _ = self.cli("sbom", self.root / "ws", *extra)
        self.assertEqual(code, 0)
        return json.loads(out)

    def test_versions_come_from_the_underlay(self):
        bom = self.make("--underlay", self.root / "ros")
        self.assertEqual(
            {c["name"]: c["version"] for c in bom["components"]},
            {"arm_driver": "1.2.0", "arm_msgs": "1.2.0", "rclcpp": "28.1.0", "rcl": "9.2.0"},
        )

    def test_every_reference_exists(self):
        bom = self.make()
        refs = {c["bom-ref"] for c in bom["components"]} | {"product"}
        for d in bom["dependencies"]:
            self.assertLessEqual({d["ref"], *d["dependsOn"]}, refs)

    def test_own_output_passes_and_a_gap_is_found(self):
        bom = self.make("--underlay", self.root / "ros")
        path = self.write("bom.json", json.dumps(bom))
        code, out, _ = self.cli("check", self.root / "ws", "--sbom", path, "--format", "json")
        self.assertEqual(code, 0)
        self.assertNotIn("BOM00", out)
        bom["components"] = [c for c in bom["components"] if c["name"] != "rclcpp"]
        path.write_text(json.dumps(bom))
        code, out, _ = self.cli("check", self.root / "ws", "--sbom", path)
        self.assertEqual(code, 1)
        self.assertIn("1 of 3 packages", out)

    def test_spdx_and_debian_names(self):
        doc = {"spdxVersion": "SPDX-2.3", "creationInfo": {"created": "x", "creators": ["Tool: x"]}, "packages": [
            {"SPDXID": "1", "name": "ros-jazzy-rclcpp", "versionInfo": "1"},
            {"SPDXID": "2", "name": "arm-driver"}, {"SPDXID": "3", "name": "arm_msgs"}]}
        report = checks.run(workspace.load(self.root / "ws"), json.dumps(doc), "s.json")
        ids = {f.id for f in report.findings}
        self.assertNotIn("BOM003", ids)
        self.assertLessEqual({"BOM004", "BOM005"}, ids)

    def test_unusable_sboms(self):
        for text in ("", "[]", "{}", '{"@context": "x"}', '{"bomFormat": "CycloneDX", "components": [1]}'):
            with self.subTest(text), self.assertRaises(ValueError):
                sbom.read(text)


class Cli(Case):
    def test_exit_codes(self):
        self.write("a/package.xml", package())
        self.assertEqual(self.cli("check", self.root)[0], 0)
        self.assertEqual(self.cli("check", self.root, "--fail-on", "warning")[0], 1)
        self.assertEqual(self.cli("check", self.root / "nope")[0], 2)
        self.assertEqual(self.cli("check", self.root, "--sbom", self.root / "nope")[0], 2)

    def test_annotations_cannot_be_injected(self):
        self.write("a/package.xml", package(name="x%0A::error::y", version="0.0.0"))
        out = self.cli("check", self.root, "--format", "github")[1]
        self.assertIn("x%250A::error::y", out)
        self.assertFalse(any(line.startswith("::error::y") for line in out.splitlines()))


if __name__ == "__main__":
    unittest.main()
