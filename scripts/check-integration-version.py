"""Check the stable version used by the integration release workflow (Python 3.11+)."""
import json
import re
import sys
import tomllib
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def field(path, pattern):
    match = re.search(pattern, (ROOT / path).read_text(encoding="utf-8"), re.MULTILINE)
    if not match:
        raise ValueError(f"Missing release version in {path}")
    return match[1]


def check(version):
    if not re.fullmatch(r"(?:0|[1-9]\d*)(?:\.(?:0|[1-9]\d*)){2}", version):
        raise SystemExit("Use a stable X.Y.Z version without a leading v.")
    versions = {}
    for path in ("sdks/javascript/package.json", "cli/package.json", "plugins/puppet/metadata.json"):
        versions[path] = json.loads((ROOT / path).read_bytes())["version"]
    versions["CLI SDK dependency"] = json.loads((ROOT / "cli/package.json").read_bytes())["devDependencies"]["@credentials-one/sdk"]
    for path, section in (("sdks/rust/Cargo.toml", "package"), ("sdks/python/pyproject.toml", "project")):
        versions[path] = tomllib.loads((ROOT / path).read_text(encoding="utf-8"))[section]["version"]
    for path in ("sdks/java/pom.xml", "plugins/jenkins/pom.xml"):
        versions[path] = ET.parse(ROOT / path).findtext("{*}version")
    versions["Jenkins SDK dependency"] = ET.parse(ROOT / "plugins/jenkins/pom.xml").findtext(
        ".//{*}dependency[{*}groupId='one.credentials']/{*}version")
    path = "sdks/csharp/Credentials.One.Sdk.csproj"
    versions[path] = ET.parse(ROOT / path).findtext("./PropertyGroup/Version")
    for path, pattern in (
        ("sdks/ruby/credentials-one.gemspec", r"^\s*spec.version = '([^']+)'"),
        ("plugins/chef/metadata.rb", r"^version '([^']+)'"),
        ("plugins/ansible/galaxy.yml", r"^version: ([^\s]+)"),
        ("plugins/kubernetes/charts/credentials-one/Chart.yaml", r"^version: ([^\s]+)"),
        ("plugins/docker/main.go", r'^var version = "([^"]+)"'),
        ("plugins/terraform/main.go", r'^var version = "([^"]+)"'),
    ):
        versions[path] = field(path, pattern)
    versions["chart appVersion"] = field("plugins/kubernetes/charts/credentials-one/Chart.yaml", r'^appVersion: "([^"]+)"')
    for name in ("docker", "kubernetes", "terraform"):
        path = f"plugins/{name}/go.mod"
        versions[path] = field(path, r"github\.com/credentials-one/credentials/sdks/go v([\d.]+)")
    mismatches = [f"{name}: {actual}" for name, actual in versions.items() if actual != version]
    if mismatches:
        raise SystemExit(f"Expected {version}. Check " + ", ".join(mismatches))
    print(f"Release metadata matches {version}.")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python scripts/check-integration-version.py X.Y.Z")
    check(sys.argv[1])
