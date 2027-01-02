"""Propagate breaking SDK releases to the server group, never the reverse."""

import argparse
import re
import subprocess
import tomllib
from pathlib import Path


def parse(version: str) -> tuple[int, int, int]:
    major, minor, patch = map(int, version.split("."))
    return major, minor, patch


def next_breaking(version: str) -> tuple[int, int, int]:
    """First version outside Cargo's default caret requirement."""
    major, minor, patch = parse(version)
    if major:
        return major + 1, 0, 0
    if minor:
        return 0, minor + 1, 0
    return 0, 0, patch + 1


def server_bump(old_sdk: str, sdk: str, old_server: str, server: str) -> str | None:
    # The two groups can be many releases apart. Compare each to its own base.
    if parse(sdk) < parse(old_sdk) or parse(server) < parse(old_server):
        raise ValueError("release versions cannot decrease")
    target = next_breaking(old_server)
    if parse(sdk) >= next_breaking(old_sdk) and parse(server) < target:
        return ".".join(map(str, target))
    return None


# Workspace crates intentionally published independently of the sdk/server version groups.
INDEPENDENT_PACKAGES = {"s2-h2"}


def groups() -> dict[str, list[str]]:
    packages = tomllib.loads(Path("release-plz.toml").read_text())["package"]
    result = {"sdk": [], "server": []}
    for package in packages:
        name = package["name"]
        if name in INDEPENDENT_PACKAGES:
            if "version_group" in package:
                raise ValueError(f"independent package {name} must not set version_group")
            continue
        result[package["version_group"]].append(name)
    return result


def versions(groups: dict[str, list[str]]) -> dict[str, str]:
    workspace = tomllib.loads(Path("Cargo.toml").read_text())["workspace"]
    crates = {}
    for member in workspace["members"]:
        package = tomllib.loads(Path(member, "Cargo.toml").read_text())["package"]
        crates[package["name"]] = package["version"]

    # A major.minor requirement would let a new crate pick an older sibling
    # that lacks the types or conversions it needs (see PR #834).
    dependencies = workspace["dependencies"]
    for name in crates.keys() & dependencies.keys():
        if dependencies[name].get("version") != crates[name]:
            raise ValueError(f"workspace dependency {name} must specify {crates[name]}")

    result = {}
    for group, names in groups.items():
        members = {name: crates[name] for name in names}
        if len(set(members.values())) != 1:
            raise ValueError(f"inconsistent {group} versions: {members}")
        result[group] = members[names[0]]
    return result


def base_version(base: str, member: str) -> str:
    manifest = subprocess.check_output(
        ["git", "show", f"{base}:{member}/Cargo.toml"], text=True
    )
    return tomllib.loads(manifest)["package"]["version"]


def update_body(body: str, names: list[str], old: str, new: str) -> str:
    """Update only release-plz's server summary rows and changelog headings."""
    for name in names:
        pattern = rf"^(\* `{re.escape(name)}`: \S+ -> ){re.escape(old)}(?=\s|$)"
        body, count = re.subn(pattern, rf"\g<1>{new}", body, flags=re.MULTILINE)
        if count != 1:
            raise ValueError(f"expected one {name} release summary for {old}")
        # The full changelog is omitted for large releases.
        heading = f"## `{name}`\n\n<blockquote>\n\n## ["
        body = body.replace(f"{heading}{old}]", f"{heading}{new}]")
    return body


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", required=True)
    parser.add_argument(
        "--apply-to-pr", help="fix the checked-out release PR and its summary"
    )
    args = parser.parse_args()

    members = groups()
    current = versions(members)
    sdk, server = current["sdk"], current["server"]
    old_server = base_version(args.base, "cli")
    target = server_bump(base_version(args.base, "sdk"), sdk, old_server, server)
    if target is None:
        return
    if not args.apply_to_pr:
        raise SystemExit(
            f"breaking SDK release {sdk} requires server {target} or later"
        )
    # set-version renames the latest changelog entry. Only rename an unpublished one.
    if server == old_server:
        raise SystemExit("release-plz did not prepare the dependent server release")

    pr = args.apply_to_pr
    body = subprocess.check_output(
        ["gh", "pr", "view", pr, "--json", "body", "--jq", ".body"], text=True
    )
    body = update_body(body, members["server"], server, target)
    # release-plz gives dependency-only updates a patch. Let it rewrite all
    # manifests, workspace requirements, changelogs and the root lockfile.
    changes = [f"{name}@{target}" for name in members["server"]]
    subprocess.run(["release-plz", "set-version", *changes], check=True)
    if versions(members) != {"sdk": sdk, "server": target}:
        raise SystemExit("release-plz did not apply the expected group versions")

    title = "chore: release" + (f" v{sdk}" if sdk == target else "")
    subprocess.run(
        ["gh", "pr", "edit", pr, "--title", title, "--body-file", "-"],
        input=body,
        text=True,
        check=True,
    )


if __name__ == "__main__":
    main()
