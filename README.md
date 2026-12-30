# ros2-eu-check

A command line tool that reads a ROS 2 workspace and its SBOM, and lists gaps against two EU laws for robots:

- the **Cyber Resilience Act**, (EU) 2024/2847. Reporting duties have applied since 11 September 2026, the rest applies from 11 December 2027.
- the **Machinery Regulation**, (EU) 2023/1230. It applies from 20 January 2027.

It needs Python 3.10 or newer and nothing else. It makes no network connection, and it runs nothing from your workspace.

> It lists gaps that can be seen in files. It is not a conformity assessment and not legal advice. **No findings does not mean that your robot is compliant.**

## Why

Scanners often miss ROS packages in source code, because they do not read `package.xml`. We ran Syft 1.57.2 on the source of three projects on 30 December 2026, and counted how many of the packages and run-time dependencies named in `package.xml` were in its SBOM:

| Source repository | Named in package.xml | In the Syft SBOM | In the `ros2-eu-check` SBOM |
|---|---|---|---|
| Nav2 | 111 | 0 | 111 |
| MoveIt 2 | 131 | 0 | 131 |
| TurtleBot 4 | 19 | 0 | 19 |

This is about source folders. In a finished container image, Syft does find ROS packages that were installed with apt. Use both: a scanner for the image, and this tool for what your own packages declare.

## Install

```sh
pip install git+https://github.com/ajcxyz/ros2-eu-check
```

## Use

```sh
# Look for gaps in the workspace
ros2-eu-check check ~/ros2_ws/src

# Write a CycloneDX 1.6 SBOM, with versions from the installed ROS distribution
ros2-eu-check sbom ~/ros2_ws/src --underlay /opt/ros/jazzy --name my-robot -o sbom.cdx.json

# Check an SBOM, from this tool or any other, against the workspace
ros2-eu-check check ~/ros2_ws/src --sbom sbom.cdx.json
```

Part of the output for MoveIt 2:

```
moveit2: 41 ROS packages, 90 external run-time dependencies

WARNINGS (3)
  DEP001  moveit2.repos:3: moveit_msgs follows 'ros2', which looks like a branch. Two builds can contain different code. Pin a commit or a release tag.
          [CRA Annex I Part II (1)]
```

`--format json` gives everything, with checksums of the files that may matter for safety. The exit code is 1 if there are errors, or from the level you set with `--fail-on`, and 2 if the tool could not run.

### In GitHub Actions

Findings appear as annotations in the pull request.

```yaml
- uses: actions/checkout@v4
- uses: ajcxyz/ros2-eu-check@main   # better: pin a commit
  with:
    path: src
    fail-on: error
```

## What it checks

| Check | Level | What it looks for | Relates to |
|---|---|---|---|
| BOM001, BOM002 | error | SBOM that cannot be read, or is empty | CRA Annex I Part II (1) |
| BOM003 | error | Packages and run-time dependencies in `package.xml` that the SBOM does not name | CRA Annex I Part II (1) |
| BOM004, BOM005 | warning | Components without version, supplier or identifier; SBOM without time, author or relationships | NTIA minimum elements, not in the law |
| PKG001 | error | `package.xml` that cannot be read | CRA Annex I Part II (1) |
| PKG002 | warning | Package without a real version | CRA Annex I Part II (1) |
| PKG003, PKG004 | warning | Licence or maintainer missing, or still the template text | Good practice |
| DEP001 | warning | `.repos` entry that follows a branch | CRA Annex I Part II (1) |
| IMG001 | warning | Docker base image without a fixed tag | CRA Annex I Part II (1) |
| IMG002 | note | Docker base image without a digest | Good practice |
| EOL001, EOL002 | error, warning | ROS 2 distribution after its end of life, or less than a year before it | CRA Annex I Part II (2) |
| SEC001, SEC002 | warning | No `SECURITY.md`, or one without a contact | CRA Annex I Part II (5), (6), Annex II (2) |
| SEC003 | note | No year until which you offer security updates | CRA Annex II (7) |
| NET001 | note | No sign of SROS 2 | CRA Annex I Part I (2) |
| MCH001 | note | Files with motion limits or safety functions, as a first list of what to identify and protect | Machinery Regulation Annex III 1.1.9 |

"Relates to" means that the check helps with that passage. The law does not ask for a `SECURITY.md` or a pinned `.repos` file by name. For MCH001, only you can decide what matters for safety: the tool looks at names and joint limits, and will list too much and miss some.

## What it does not do

- It does not look for known vulnerabilities. Run a scanner such as Trivy or Grype on your image.
- It does not see system libraries, vendored source code, firmware or safety controller programs. Its own SBOM is marked as incomplete for that reason.
- It does not know whether a law applies to your product, or whether your risk assessment is right.
- It reads CycloneDX JSON and SPDX 2.x JSON. SPDX 3, XML and tag-value files are not supported yet.
- End-of-life dates are a [table in the code](src/ros2_eu_check/checks.py), copied from the [ROS 2 documentation](https://docs.ros.org/en/rolling/Releases.html) on 30 December 2026.

For a wider set of evidence, such as VEX, SROS 2 keystore audits and a draft technical file, look at [cra-robot](https://github.com/hristo2612/cra-robot).

## The laws

Read the text itself before you decide anything: [Regulation (EU) 2024/2847](https://eur-lex.europa.eu/eli/reg/2024/2847/oj), [Regulation (EU) 2023/1230](https://eur-lex.europa.eu/eli/reg/2023/1230/oj). If a reference here is wrong, please open an issue.

## Tests

```sh
pip install . && python -m unittest discover -s tests
```

## Licence

Apache-2.0. Made by Andreu Juvilla, who is building Armward. The Armward name is not covered by the licence.
