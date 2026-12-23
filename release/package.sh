#!/usr/bin/env bash
# Archives, npm packages and checksums from the programs:
#   bash release/package.sh <programs> <out>
set -euo pipefail
programs=$1 out=$2
version=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)
mkdir -p "$out"
out=$(cd "$out" && pwd)
for folder in "$programs"/*/; do
  target=$(basename "$folder")
  name="heim-v$version-$target"
  copy=$(mktemp -d)
  cp -r "$folder" "$copy/$name"
  case $target in
    *windows*) (cd "$copy" && zip -q -r "$out/$name.zip" "$name") ;;
    *) chmod 755 "$copy/$name/heim"
       tar -C "$copy" --owner=0 --group=0 -czf "$out/$name.tar.gz" "$name" ;;
  esac
  rm -r "$copy"
done
node release/npm.mjs "$programs" "$out"
rm -r "$out/work"
(cd "$out" && sha256sum -- * > SHA256SUMS)
