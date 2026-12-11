import json, os, re, sys, tomllib
from pathlib import Path

tag = os.environ.get("GITHUB_REF_NAME", "")
if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(?:-(?:alpha|beta|rc)\.[0-9]+)?", tag):
    sys.exit("Expected a version tag such as v0.1.0 or v0.2.0-rc.1")
if Path("package.json").exists():
    version = json.loads(Path("package.json").read_text())["version"]
    if tag != "v" + version:
        sys.exit("Tag must match package.json version")
    if any(str(value).startswith(("workspace:", "file:", "link:")) for key in ["dependencies", "optionalDependencies", "peerDependencies"] for value in json.loads(Path("package.json").read_text()).get(key, {}).values()):
        sys.exit("Local dependencies cannot be published")
elif Path("pyproject.toml").exists():
    version = tomllib.loads(Path("pyproject.toml").read_text())["project"]["version"]
    if tag != "v" + version:
        sys.exit("Tag must match pyproject.toml version")
