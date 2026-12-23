#!/usr/bin/env python3
"""Prints the licenses of everything that is compiled into heim for a target.

    python3 release/notices.py <target> > THIRD-PARTY-NOTICES.txt

The texts come from the sources that cargo downloaded. Crates without one are
listed by name, so that nothing is left out in silence.
"""
import json
import pathlib
import subprocess
import sys

NAMES = ("license", "licence", "copying", "notice", "unlicense", "copyright")


def cargo(*args):
    return subprocess.run(["cargo", *args], check=True, capture_output=True, text=True).stdout


def texts_in(folder):
    found = []
    for path in sorted(folder.iterdir()):
        if path.is_file() and path.name.lower().startswith(NAMES):
            found.append(path.read_text("utf-8", "replace").strip())
    return found


def main():
    target = sys.argv[1]
    options = ["--locked", "--features", "sigstore", "--filter-platform", target]
    metadata = json.loads(cargo("metadata", "--format-version", "1", *options))
    # Only what ends up in the program, not what tests or builds use.
    tree = cargo("tree", "--locked", "--features", "sigstore", "--target", target,
                 "--edges", "normal", "--prefix", "none", "--format", "{p}")
    used = {tuple(line.split()[:2]) for line in tree.splitlines() if line.strip()}
    without, by_text = [], {}
    for package in sorted(metadata["packages"], key=lambda p: (p["name"], p["version"])):
        if package["source"] is None or (package["name"], "v" + package["version"]) not in used:
            continue
        label = f"{package['name']} {package['version']} ({package['license']})"
        texts = texts_in(pathlib.Path(package["manifest_path"]).parent)
        if not texts:
            without.append(f"{label} {package['repository']}")
        for text in texts:
            by_text.setdefault(text, []).append(label)
    if not by_text:
        sys.exit("no license found")
    sys.stdout.reconfigure(encoding="utf-8", newline="\n")
    print("heim contains the following software.\n")
    if without:
        print("These carry no license file in their package; the license they name is in brackets:")
        print("\n".join(f"  {w}" for w in without) + "\n")
    for text, labels in by_text.items():
        print("=" * 78 + "\n" + "\n".join(labels) + "\n" + "-" * 78 + "\n" + text + "\n")


main()
